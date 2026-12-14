//! Reassembly of received handshake fragments (RFC 9147 §5.2, §5.5; RFC
//! 6347 §4.2.2, §4.2.3).

use crate::codec::{HandshakeFragment, HandshakeType};

use crate::fragment::error::{FragmentError, UnprotectedReject};

/// The largest `length` a DTLSHandshake header can carry (`uint24`).
pub const MAX_HANDSHAKE_LEN: usize = (1 << 24) - 1;

/// How many disjoint byte ranges one partial message may have. Honest
/// senders send contiguous ranges, so holes come from lost fragments
/// only; a fragment that would make more is dropped
/// ([`FragmentError::TooFragmented`]).
pub const MAX_RANGES_PER_MESSAGE: usize = 32;

/// Default limit for message types without their own (1 KiB; docs/DESIGN.md
/// §5.4, "1 KiB (others)").
pub const DEFAULT_MAX_MESSAGE_LEN: usize = 1024;
/// Default limit for ClientHello (8 KiB; docs/DESIGN.md §5.4 and Q2).
pub const DEFAULT_MAX_CLIENT_HELLO_LEN: usize = 8 * 1024;
/// Default limit for Certificate (16 KiB; docs/DESIGN.md §5.4 and Q2).
pub const DEFAULT_MAX_CERTIFICATE_LEN: usize = 16 * 1024;
/// Default limit for the server's messages a client receives that can
/// pass 1 KiB: ServerHello (a SecP384r1MLKEM1024 share alone is 1665
/// bytes, RFC 10024 §4), EncryptedExtensions, CertificateRequest
/// (certificate_authorities) and NewSessionTicket (4 KiB).
pub const DEFAULT_MAX_SERVER_MESSAGE_LEN: usize = 4 * 1024;
/// Default bound on all buffered messages together (24 KiB; docs/DESIGN.md
/// §5.4, "Reassembly buffer per connection").
pub const DEFAULT_MAX_BUFFERED_BYTES: usize = 24 * 1024;
/// Default bound on messages buffered ahead of the next expected one
/// (8 KiB): the rest of [`DEFAULT_MAX_BUFFERED_BYTES`] is kept for the
/// next message, whatever its size.
pub const DEFAULT_MAX_AHEAD_BYTES: usize = 8 * 1024;
/// Default number of messages buffered past the next expected one (8).
/// A DTLS 1.3 server flight has up to six messages (ServerHello to
/// Finished), so a Finished that arrives first is still kept.
pub const DEFAULT_MAX_MESSAGES_AHEAD: u16 = 8;

/// Bounds on what a connection buffers of the peer's handshake messages.
/// Every buffer that grows with the peer's input is bounded by these
/// (docs/DESIGN.md §5.4).
///
/// The memory a reassembler holds for message bodies is at most
/// [`max_buffered_bytes`](Self::max_buffered_bytes), plus a fixed amount
/// of bookkeeping per message (at most
/// [`max_messages_ahead`](Self::max_messages_ahead) + 1 messages, each
/// with at most 32 ranges).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassemblyLimits {
    default_max_len: usize,
    per_type: Vec<(HandshakeType, usize)>,
    max_buffered_bytes: usize,
    max_ahead_bytes: usize,
    max_messages_ahead: u16,
}

impl Default for ReassemblyLimits {
    /// The defaults of docs/DESIGN.md §5.4: ClientHello 8 KiB, Certificate
    /// 16 KiB, ServerHello, EncryptedExtensions, CertificateRequest and
    /// NewSessionTicket 4 KiB, others 1 KiB; 24 KiB buffered in all, 8 KiB
    /// of it ahead of the next message; 8 messages ahead.
    fn default() -> Self {
        Self {
            default_max_len: DEFAULT_MAX_MESSAGE_LEN,
            per_type: vec![
                (HandshakeType::CLIENT_HELLO, DEFAULT_MAX_CLIENT_HELLO_LEN),
                (HandshakeType::CERTIFICATE, DEFAULT_MAX_CERTIFICATE_LEN),
                (HandshakeType::SERVER_HELLO, DEFAULT_MAX_SERVER_MESSAGE_LEN),
                (
                    HandshakeType::ENCRYPTED_EXTENSIONS,
                    DEFAULT_MAX_SERVER_MESSAGE_LEN,
                ),
                (
                    HandshakeType::CERTIFICATE_REQUEST,
                    DEFAULT_MAX_SERVER_MESSAGE_LEN,
                ),
                (
                    HandshakeType::NEW_SESSION_TICKET,
                    DEFAULT_MAX_SERVER_MESSAGE_LEN,
                ),
            ],
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_BYTES,
            max_ahead_bytes: DEFAULT_MAX_AHEAD_BYTES,
            max_messages_ahead: DEFAULT_MAX_MESSAGES_AHEAD,
        }
    }
}

impl ReassemblyLimits {
    /// The largest message of type `msg_type` that is accepted.
    pub fn max_message_len(&self, msg_type: HandshakeType) -> usize {
        self.per_type
            .iter()
            .find(|(t, _)| *t == msg_type)
            .map_or(self.default_max_len, |&(_, len)| len)
    }

    /// The largest message of any type that is accepted.
    pub fn largest_message_len(&self) -> usize {
        self.per_type
            .iter()
            .map(|&(_, len)| len)
            .fold(self.default_max_len, usize::max)
    }

    /// The bound on all buffered message bodies together.
    pub fn max_buffered_bytes(&self) -> usize {
        self.max_buffered_bytes
    }

    /// The bound on the bodies of messages past the next expected one.
    pub fn max_ahead_bytes(&self) -> usize {
        self.max_ahead_bytes
    }

    /// How far past the next expected `message_seq` fragments are kept.
    pub fn max_messages_ahead(&self) -> u16 {
        self.max_messages_ahead
    }

    /// Sets the limit for one message type.
    pub fn with_max_message_len(mut self, msg_type: HandshakeType, len: usize) -> Self {
        match self.per_type.iter_mut().find(|(t, _)| *t == msg_type) {
            Some(entry) => entry.1 = len,
            None => self.per_type.push((msg_type, len)),
        }
        self
    }

    /// Sets the limit for every message type without its own.
    pub fn with_default_max_message_len(mut self, len: usize) -> Self {
        self.default_max_len = len;
        self
    }

    /// Sets the bound on all buffered message bodies together.
    pub fn with_max_buffered_bytes(mut self, bytes: usize) -> Self {
        self.max_buffered_bytes = bytes;
        self
    }

    /// Sets the bound on the bodies of messages past the next one.
    pub fn with_max_ahead_bytes(mut self, bytes: usize) -> Self {
        self.max_ahead_bytes = bytes;
        self
    }

    /// Sets how far past the next expected `message_seq` fragments are
    /// kept (0: only the next message).
    pub fn with_max_messages_ahead(mut self, n: u16) -> Self {
        self.max_messages_ahead = n;
        self
    }

    internal! {
        /// Checks the limits: no message limit above `2^24 - 1`, and room for
        /// the largest message beside everything buffered ahead of it
        /// (`largest_message_len + max_ahead_bytes <= max_buffered_bytes`),
        /// so that the next expected message always fits and messages ahead
        /// cannot crowd it out.
        pub fn validate(&self) -> Result<(), FragmentError> {
            let largest = self.largest_message_len();
            if largest > MAX_HANDSHAKE_LEN {
                return Err(FragmentError::InvalidConfig(
                    "a message length limit is above 2^24 - 1",
                ));
            }
            if largest.saturating_add(self.max_ahead_bytes) > self.max_buffered_bytes {
                return Err(FragmentError::InvalidConfig(
                    "largest message limit + max_ahead_bytes is above max_buffered_bytes",
                ));
            }
            Ok(())
        }
    }
}

/// A complete handshake message, reassembled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// `msg_type`.
    pub msg_type: HandshakeType,
    /// `message_seq`.
    pub message_seq: u16,
    /// The message body (`length` bytes).
    pub body: Vec<u8>,
}

impl Message {
    fn len24(&self) -> [u8; 3] {
        let [_, a, b, c] = u32::try_from(self.body.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes();
        [a, b, c]
    }

    /// The TLS 1.3 handshake header (`msg_type`, `length`) that goes into
    /// the DTLS 1.3 transcript before the body (RFC 9147 §5.2: "the
    /// message transcript is computed over the original TLS 1.3-style
    /// Handshake messages without the message_seq, fragment_offset, and
    /// fragment_length values").
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn tls_header(&self) -> [u8; 4] {
        let [a, b, c] = self.len24();
        [self.msg_type.0, a, b, c]
    }

    /// The DTLS handshake header of the message as if it had not been
    /// fragmented (`fragment_offset` 0, `fragment_length` = `length`),
    /// which goes into the DTLS 1.2 transcript before the body (RFC 6347
    /// §4.2.6).
    pub fn dtls12_header(&self) -> [u8; 12] {
        let [a, b, c] = self.len24();
        let [s0, s1] = self.message_seq.to_be_bytes();
        [self.msg_type.0, a, b, c, s0, s1, 0, 0, 0, a, b, c]
    }
}

/// Whether a fragment came in an authenticated record.
///
/// [`Protection::Unprotected`] is for fragments from records anyone on the
/// path can forge: DTLS 1.3 epoch 0 (ClientHello, ServerHello,
/// HelloRetryRequest) and every DTLS 1.2 handshake message before
/// Finished. Such a fragment never causes a fatal error (RFC 6347
/// §4.1.2.7 and RFC 9147 §4.5.2 discard bad records silently) and never
/// overrides authenticated data. [`Protection::Protected`] is for
/// fragments from records that deprotected (DTLS 1.3 epoch 2 and later,
/// DTLS 1.2 epoch 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protection {
    /// From a record that is not authenticated.
    Unprotected,
    /// From a record that deprotected.
    Protected,
}

/// What [`Reassembler::push`] did with a fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Push {
    /// The fragment belongs to a message already delivered by
    /// [`Reassembler::pop`] (`message_seq` below the next expected one) and
    /// was discarded (RFC 9147 §5.2: "If the sequence number is less than
    /// next_receive_seq, the message MUST be discarded"). If the message
    /// belongs to a flight the caller already answered, the peer
    /// retransmitted that flight and may not have our response (RFC 9147
    /// §5.8.1, case 3; RFC 6347 §4.2.4). If it belongs to the flight
    /// still being received (a retransmission that also carries pieces
    /// we lack), the fragment was processed and its record may be
    /// acknowledged (RFC 9147 §7); the caller knows where the peer's
    /// current flight starts.
    Old {
        /// The fragment's `message_seq`.
        message_seq: u16,
    },
    /// The fragment was buffered (or every byte of it already was). The
    /// record that carried it may be acknowledged (RFC 9147 §7).
    Buffered {
        /// The fragment added bytes not received before (or completed an
        /// empty message).
        new_bytes: bool,
        /// Its message is complete (now or before).
        complete: bool,
        /// The fragment was not the next piece expected: another message
        /// than the next one, or a gap before it in the next one. RFC 9147
        /// §7.1 recommends an ACK then.
        out_of_order: bool,
    },
}

impl Push {
    /// True for [`Push::Buffered`]: the record may be acknowledged.
    #[cfg(feature = "unstable-internals")]
    pub fn is_buffered(&self) -> bool {
        matches!(self, Self::Buffered { .. })
    }
}

/// A message being reassembled (or complete, waiting for `pop`).
#[derive(Clone, Debug)]
struct Slot {
    seq: u16,
    msg_type: HandshakeType,
    body: Vec<u8>,
    /// Received byte ranges: sorted, disjoint and not adjacent.
    ranges: Vec<(usize, usize)>,
    /// Set by the first fragment of an empty message, or when `ranges`
    /// covers the body.
    complete: bool,
    /// The bytes came from protected fragments. A message's fragments all
    /// come in one epoch (RFC 9147 §4.2.1: retransmissions use "the same
    /// epoch and keying material as the original transmission"), so a
    /// slot never mixes the two.
    protected: bool,
}

impl Slot {
    /// The bytes from 0 received without a gap.
    fn prefix(&self) -> usize {
        match self.ranges.first() {
            Some(&(0, end)) => end,
            _ => 0,
        }
    }
}

/// Reassembles handshake messages from fragments that may arrive in any
/// order, duplicated, or overlapping (RFC 9147 §5.5: "DTLS
/// implementations MUST be able to handle overlapping fragment ranges"),
/// and hands them out complete, in `message_seq` order.
///
/// Memory is bounded by [`ReassemblyLimits`]. A message's buffer is
/// allocated (its full `length`) when its first fragment is accepted, so
/// a fragment claiming a long message costs the limit, not more.
#[derive(Clone, Debug)]
pub struct Reassembler {
    limits: ReassemblyLimits,
    /// The next `message_seq` to deliver; `2^16` once all are used.
    next: u32,
    /// Sorted by `seq`, every one `>= next`.
    slots: Vec<Slot>,
    /// Unprotected fragments are refused.
    protected_only: bool,
}

impl Reassembler {
    /// A reassembler that expects `message_seq` 0 first.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn new(limits: ReassemblyLimits) -> Result<Self, FragmentError> {
        Self::starting_at(limits, 0)
    }

    /// A reassembler that expects `next_seq` first: for a server that
    /// took the peer's earlier messages elsewhere (a stateless acceptor
    /// answered ClientHello 0 with a HelloRetryRequest, so the connection
    /// starts at ClientHello 1; RFC 9147 §5.2, §5.1).
    pub fn starting_at(limits: ReassemblyLimits, next_seq: u16) -> Result<Self, FragmentError> {
        limits.validate()?;
        Ok(Self {
            limits,
            next: u32::from(next_seq),
            slots: Vec::new(),
            protected_only: false,
        })
    }

    /// The limits.
    #[cfg(feature = "unstable-internals")]
    pub fn limits(&self) -> &ReassemblyLimits {
        &self.limits
    }

    /// The next `message_seq` [`pop`](Self::pop) delivers (`next_receive_seq`
    /// of RFC 9147 §5.2). `65536` once message 65535 was delivered: every
    /// later fragment is then [`Push::Old`].
    pub fn next_seq(&self) -> u32 {
        self.next
    }

    /// The bytes of message bodies held now.
    pub fn buffered_bytes(&self) -> usize {
        self.slots.iter().map(|s| s.body.len()).sum()
    }

    /// The bytes of the bodies of messages past the next expected one.
    #[cfg(feature = "unstable-internals")]
    pub fn ahead_bytes(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| u32::from(s.seq) != self.next)
            .map(|s| s.body.len())
            .sum()
    }

    /// The bytes received so far of the messages held (the sum of their
    /// received ranges; at most [`buffered_bytes`](Self::buffered_bytes)).
    pub fn received_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(|s| {
                if s.complete {
                    s.body.len()
                } else {
                    s.ranges
                        .iter()
                        .map(|&(a, b)| b.saturating_sub(a))
                        .sum::<usize>()
                }
            })
            .sum()
    }

    /// True if nothing is buffered.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The number of messages held (partial or complete).
    #[cfg(feature = "unstable-internals")]
    pub fn messages(&self) -> usize {
        self.slots.len()
    }

    /// True if [`pop`](Self::pop) has a message.
    pub fn has_ready(&self) -> bool {
        self.slots
            .first()
            .is_some_and(|s| u32::from(s.seq) == self.next && s.complete)
    }

    /// The protection of the message [`pop`](Self::pop) would return, if
    /// one is ready. A DTLS 1.2 endpoint takes the unprotected messages of
    /// its peer's flight one by one and leaves a protected one (the
    /// Finished, which may arrive before the ChangeCipherSpec) in place
    /// until its state machine has accepted the ChangeCipherSpec.
    pub fn next_ready_protection(&self) -> Option<Protection> {
        let slot = self.slots.first()?;
        (u32::from(slot.seq) == self.next && slot.complete).then_some(if slot.protected {
            Protection::Protected
        } else {
            Protection::Unprotected
        })
    }

    /// True if any byte of the next expected message, or of a later one,
    /// has arrived in a protected record: the peer's next flight has
    /// started (RFC 9147 §7, "receiving a message from a handshake flight
    /// implicitly acknowledges all messages from the previous
    /// flight(s)"). Unprotected fragments do not count, because anyone can
    /// forge one and stop our retransmissions with it; for a flight that is
    /// unprotected (DTLS 1.3 ServerHello, DTLS 1.2 before Finished), take
    /// the implicit acknowledgement from the first message
    /// [`pop`](Self::pop) delivers instead.
    pub fn has_started(&self) -> bool {
        self.slots.iter().any(|s| s.protected)
    }

    /// Refuses unprotected fragments from now on (one way), and discards
    /// any message whose bytes are all unprotected. Call it when every
    /// message the peer may still send is protected: a DTLS 1.3 server
    /// once it has the last ClientHello (all later client messages are in
    /// epoch 2 and up); a DTLS 1.3 client once a ServerHello that is not a
    /// HelloRetryRequest was delivered (after a HelloRetryRequest the real
    /// ServerHello is still unprotected); a DTLS 1.2 endpoint once its
    /// state machine accepts the peer's ChangeCipherSpec, that is after
    /// every earlier message of the peer's flight was popped (a
    /// ChangeCipherSpec record is itself unprotected and may be forged or
    /// arrive early, so its mere arrival is not enough).
    /// Without it a forged unprotected message that completes before the
    /// genuine protected one would be delivered.
    pub fn refuse_unprotected(&mut self) {
        self.protected_only = true;
        self.slots.retain(|s| s.protected);
    }

    /// True after [`refuse_unprotected`](Self::refuse_unprotected).
    #[cfg(feature = "unstable-internals")]
    pub fn refuses_unprotected(&self) -> bool {
        self.protected_only
    }

    /// Feeds one fragment, with the protection of the record that carried
    /// it.
    ///
    /// Errors with [`Disposition::Drop`](crate::fragment::Disposition::Drop) mean
    /// the fragment was not buffered and its record must not be
    /// acknowledged. A fatal error comes only from a protected fragment;
    /// the reassembler is then unchanged, but the connection must end.
    ///
    /// Unprotected fragments are refused with
    /// [`FragmentError::UnprotectedRejected`] (a drop) wherever a protected
    /// one would be fatal, and also when the message already has
    /// protected bytes. If an unprotected fragment disagrees with a
    /// message whose bytes are all unprotected, either one may be forged:
    /// the newer one replaces the message (last writer wins), so a genuine
    /// retransmission always displaces a forgery. A protected fragment
    /// replaces a message whose bytes are all unprotected. To find room, a
    /// protected message may evict any unprotected message and an
    /// unprotected message the unprotected messages farther ahead of it.
    /// Every error leaves the reassembler as it was.
    pub fn push(
        &mut self,
        frag: &HandshakeFragment<'_>,
        protection: Protection,
    ) -> Result<Push, FragmentError> {
        let protected = protection == Protection::Protected;
        let seq = frag.message_seq;
        if u32::from(seq) < self.next {
            return Ok(Push::Old { message_seq: seq });
        }
        let reject = |reason: UnprotectedReject| FragmentError::UnprotectedRejected {
            message_seq: seq,
            reason,
        };
        if !protected && self.protected_only {
            return Err(reject(UnprotectedReject::Refused));
        }
        let length = frag.length as usize;
        let start = frag.fragment_offset as usize;
        let Some(end) = start
            .checked_add(frag.fragment.len())
            .filter(|&e| e <= length)
        else {
            return Err(if protected {
                FragmentError::FragmentOutOfRange { message_seq: seq }
            } else {
                reject(UnprotectedReject::OutOfRange)
            });
        };
        let ahead = u32::from(seq).saturating_sub(self.next);
        if ahead > u32::from(self.limits.max_messages_ahead) {
            return Err(FragmentError::TooFarAhead {
                message_seq: seq,
                next: self.next,
            });
        }
        let out_of_order_from = |prefix: usize| ahead != 0 || start > prefix;
        // an unprotected message this fragment replaces, if it succeeds
        let mut replaces: Option<u16> = None;
        if let Some(slot) = self.slots.iter_mut().find(|s| s.seq == seq) {
            match (slot.protected, protected) {
                (true, false) => return Err(reject(UnprotectedReject::ProtectedMessage)),
                // authenticated bytes win over unauthenticated ones
                (false, true) => replaces = Some(seq),
                _ => {
                    let result = if slot.msg_type != frag.msg_type {
                        Err(FragmentError::InconsistentType { message_seq: seq })
                    } else if slot.body.len() != length {
                        Err(FragmentError::InconsistentLength { message_seq: seq })
                    } else {
                        let out_of_order = out_of_order_from(slot.prefix());
                        insert(slot, start, end, frag.fragment).map(|new_bytes| Push::Buffered {
                            new_bytes,
                            complete: slot.complete,
                            out_of_order,
                        })
                    };
                    match result {
                        // two unprotected versions disagree, and either may be
                        // forged: the newer one wins, so that a genuine
                        // retransmission always displaces a forgery
                        Err(e) if e.is_fatal() && !protected => replaces = Some(seq),
                        other => return other,
                    }
                }
            }
        }
        if start == end && length != 0 {
            // an empty fragment of a non-empty message carries nothing to
            // keep, and replaces nothing
            if replaces.is_some() && !protected {
                return Err(reject(UnprotectedReject::Inconsistent));
            }
            return Ok(Push::Buffered {
                new_bytes: false,
                complete: false,
                out_of_order: out_of_order_from(0),
            });
        }
        // room for the new message, as if the replaced one were gone; a
        // protected message may evict any unprotected one, an unprotected
        // message only unprotected ones farther ahead (farthest first)
        let mut gone: Vec<u16> = replaces.into_iter().collect();
        let mut candidates = self
            .slots
            .iter()
            .rev()
            .filter(|s| !s.protected && Some(s.seq) != replaces && (protected || s.seq > seq))
            .map(|s| s.seq);
        loop {
            match self.check_new_message_without(frag, ahead, &gone) {
                Ok(()) => break,
                Err(FragmentError::MessageTooLarge { .. }) if !protected => {
                    return Err(reject(UnprotectedReject::TooLarge));
                }
                Err(e @ FragmentError::BufferLimit { .. }) => match candidates.next() {
                    Some(victim) => gone.push(victim),
                    None => return Err(e),
                },
                Err(e) => return Err(e),
            }
        }
        let mut slot = Slot {
            seq,
            msg_type: frag.msg_type,
            body: vec![0; length],
            ranges: Vec::new(),
            complete: false,
            protected,
        };
        let new_bytes = insert(&mut slot, start, end, frag.fragment)?;
        let complete = slot.complete;
        // every check passed: only now does anything change
        self.slots.retain(|s| !gone.contains(&s.seq));
        let at = self.slots.partition_point(|s| s.seq < seq);
        self.slots.insert(at, slot);
        Ok(Push::Buffered {
            new_bytes,
            complete,
            out_of_order: out_of_order_from(0),
        })
    }

    /// Checks that a new message may be buffered (its length limit and the
    /// memory bounds) as if the messages `without` were gone.
    fn check_new_message_without(
        &self,
        frag: &HandshakeFragment<'_>,
        ahead: u32,
        without: &[u16],
    ) -> Result<(), FragmentError> {
        let kept = || self.slots.iter().filter(|s| !without.contains(&s.seq));
        let buffered: usize = kept().map(|s| s.body.len()).sum();
        let ahead_used: usize = kept()
            .filter(|s| u32::from(s.seq) != self.next)
            .map(|s| s.body.len())
            .sum();
        let length = frag.length as usize;
        let max = self.limits.max_message_len(frag.msg_type);
        if length > max {
            return Err(FragmentError::MessageTooLarge {
                msg_type: frag.msg_type,
                len: length,
                max,
            });
        }
        let total = self.limits.max_buffered_bytes.saturating_sub(buffered);
        let available = if ahead == 0 {
            total
        } else {
            total.min(self.limits.max_ahead_bytes.saturating_sub(ahead_used))
        };
        if length > available {
            return Err(FragmentError::BufferLimit {
                needed: length,
                available,
            });
        }
        Ok(())
    }

    /// The next complete message in `message_seq` order, if it has
    /// arrived.
    pub fn pop(&mut self) -> Option<Message> {
        if !self.has_ready() {
            return None;
        }
        let slot = self.slots.remove(0);
        self.next = self.next.saturating_add(1);
        Some(Message {
            msg_type: slot.msg_type,
            message_seq: slot.seq,
            body: slot.body,
        })
    }
}

/// Copies `[start, end)` into the slot after checking that it agrees with
/// the bytes already there. Returns whether new bytes were added. On error
/// the slot is unchanged.
fn insert(slot: &mut Slot, start: usize, end: usize, data: &[u8]) -> Result<bool, FragmentError> {
    let seq = slot.seq;
    if slot.body.is_empty() {
        let new = !slot.complete;
        slot.complete = true;
        return Ok(new);
    }
    if start == end {
        // an empty fragment of a non-empty message carries nothing
        return Ok(false);
    }
    // every received range that overlaps the fragment must hold the same bytes
    for &(a, b) in &slot.ranges {
        let lo = a.max(start);
        let hi = b.min(end);
        if lo >= hi {
            continue;
        }
        let old = slot.body.get(lo..hi);
        let new = data.get(lo.saturating_sub(start)..hi.saturating_sub(start));
        match (old, new) {
            (Some(old), Some(new)) => {
                if let Some(i) = old.iter().zip(new).position(|(x, y)| x != y) {
                    return Err(FragmentError::ConflictingBytes {
                        message_seq: seq,
                        offset: lo.saturating_add(i),
                    });
                }
            }
            _ => return Err(FragmentError::FragmentOutOfRange { message_seq: seq }),
        }
    }
    // the ranges after the merge
    let mut merged = Vec::with_capacity(slot.ranges.len().saturating_add(1));
    let (mut lo, mut hi) = (start, end);
    let mut placed = false;
    for &(a, b) in &slot.ranges {
        if b < lo {
            merged.push((a, b));
        } else if a > hi {
            if !placed {
                merged.push((lo, hi));
                placed = true;
            }
            merged.push((a, b));
        } else {
            // overlapping or adjacent: absorb
            lo = lo.min(a);
            hi = hi.max(b);
        }
    }
    if !placed {
        merged.push((lo, hi));
    }
    let before: usize = slot.ranges.iter().map(|&(a, b)| b.saturating_sub(a)).sum();
    let after: usize = merged.iter().map(|&(a, b)| b.saturating_sub(a)).sum();
    if after == before {
        return Ok(false);
    }
    if merged.len() > MAX_RANGES_PER_MESSAGE {
        return Err(FragmentError::TooFragmented { message_seq: seq });
    }
    let dst = slot
        .body
        .get_mut(start..end)
        .ok_or(FragmentError::FragmentOutOfRange { message_seq: seq })?;
    dst.copy_from_slice(data);
    slot.complete = merged.as_slice() == [(0, slot.body.len())];
    slot.ranges = merged;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frag(seq: u16, length: u32, offset: u32, data: &[u8]) -> HandshakeFragment<'_> {
        HandshakeFragment {
            msg_type: HandshakeType::CERTIFICATE,
            length,
            message_seq: seq,
            fragment_offset: offset,
            fragment: data,
        }
    }

    #[test]
    fn unfragmented_message() {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        let p = r
            .push(&frag(0, 3, 0, b"abc"), Protection::Protected)
            .unwrap();
        assert_eq!(
            p,
            Push::Buffered {
                new_bytes: true,
                complete: true,
                out_of_order: false
            }
        );
        let m = r.pop().unwrap();
        assert_eq!(m.body, b"abc");
        assert_eq!(m.tls_header(), [11, 0, 0, 3]);
        assert_eq!(m.dtls12_header(), [11, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3]);
        assert_eq!(r.next_seq(), 1);
        assert_eq!(r.buffered_bytes(), 0);
        assert_eq!(
            r.push(&frag(0, 3, 0, b"abc"), Protection::Protected)
                .unwrap(),
            Push::Old { message_seq: 0 }
        );
    }

    #[test]
    fn ranges_merge_and_holes_are_counted() {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        let body: Vec<u8> = (0..100).collect();
        assert!(matches!(
            r.push(&frag(0, 100, 50, &body[50..60]), Protection::Protected)
                .unwrap(),
            Push::Buffered {
                out_of_order: true,
                complete: false,
                ..
            }
        ));
        r.push(&frag(0, 100, 0, &body[0..10]), Protection::Protected)
            .unwrap();
        assert_eq!(r.slots[0].ranges, [(0, 10), (50, 60)]);
        r.push(&frag(0, 100, 10, &body[10..50]), Protection::Protected)
            .unwrap();
        assert_eq!(r.slots[0].ranges, [(0, 60)]);
        assert!(!r.has_ready());
        assert!(matches!(
            r.push(&frag(0, 100, 55, &body[55..100]), Protection::Protected)
                .unwrap(),
            Push::Buffered {
                complete: true,
                new_bytes: true,
                out_of_order: false
            }
        ));
        assert_eq!(r.pop().unwrap().body, body);
    }

    #[test]
    fn too_many_holes_are_refused_and_nothing_changes() {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        let body = [7u8; 200];
        for i in 0..MAX_RANGES_PER_MESSAGE {
            let off = i * 2 + 1;
            r.push(
                &frag(0, 200, off as u32, &body[off..off + 1]),
                Protection::Protected,
            )
            .unwrap();
        }
        let before = r.slots[0].ranges.clone();
        let off = MAX_RANGES_PER_MESSAGE * 2 + 1;
        assert_eq!(
            r.push(
                &frag(0, 200, off as u32, &body[off..off + 1]),
                Protection::Protected
            ),
            Err(FragmentError::TooFragmented { message_seq: 0 })
        );
        assert_eq!(r.slots[0].ranges, before);
        // a fragment filling a hole is still taken
        r.push(&frag(0, 200, 0, &body[0..1]), Protection::Protected)
            .unwrap();
    }

    #[test]
    fn a_refused_first_fragment_leaves_no_slot() {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        // out of range
        let bad = HandshakeFragment {
            msg_type: HandshakeType::FINISHED,
            length: 2,
            message_seq: 0,
            fragment_offset: 1,
            fragment: b"ab",
        };
        assert!(r.push(&bad, Protection::Protected).unwrap_err().is_fatal());
        assert!(r.is_empty());
    }

    #[test]
    fn empty_message() {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        let f = HandshakeFragment::unfragmented(HandshakeType::SERVER_HELLO_DONE, 0, b"");
        assert_eq!(
            r.push(&f, Protection::Protected).unwrap(),
            Push::Buffered {
                new_bytes: true,
                complete: true,
                out_of_order: false
            }
        );
        assert_eq!(
            r.push(&f, Protection::Protected).unwrap(),
            Push::Buffered {
                new_bytes: false,
                complete: true,
                out_of_order: false
            }
        );
        assert_eq!(r.pop().unwrap().body, b"");
    }
}
