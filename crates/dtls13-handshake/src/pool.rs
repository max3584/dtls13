//! The pool of pending ClientHellos: fragments of ClientHellos that came
//! in several records (a hybrid key share makes a ClientHello larger than
//! many paths' MTU, docs/DESIGN.md §7.2), kept until the hello is whole.
//!
//! This is the one piece of state the acceptor keeps before a client's
//! address is validated, so everything about it is bounded and nothing
//! about it is trusted (docs/DESIGN.md §5.4, §7.2, "As implemented
//! (M10)"):
//!
//! - **Bounded memory.** Each pending hello is charged its claimed length
//!   plus [`ENTRY_OVERHEAD`] bytes (everything but its body, measured)
//!   before anything is allocated, within [`PoolConfig::max_bytes`] in
//!   all and [`PoolConfig::max_hellos_per_address`] hellos and
//!   [`PoolConfig::max_bytes_per_address`] claimed bytes per address.
//!   To find room, a new hello may evict, first within its address, then
//!   in the whole pool, any hello older than [`STALE_AFTER`] (the oldest
//!   first), else the hello that received the fewest bytes per byte it
//!   is charged, and only if it received fewer than the new hello's
//!   first fragment. A tie keeps the hello already there. Claims below
//!   [`PoolConfig::min_hello_len`] are refused. To push a genuine hello
//!   out, a forger must send about as many bytes per byte charged as the
//!   genuine client (about 0.4 of the charge): holding the default pool
//!   costs about 2 Mbit/s (docs/DESIGN.md §7, "As implemented (M10)").
//!   A hello lives [`PoolConfig::lifetime`] (10 s) from its first fragment,
//!   however many fragments follow, so a trickle cannot keep it alive.
//! - **No reply.** Nothing is sent for a fragment; a whole hello is then
//!   answered exactly as an unfragmented one would be (a
//!   HelloRetryRequest, a connection after a valid cookie, an alert),
//!   within three times the bytes of the datagrams that carried it (RFC
//!   9147 §5.1).
//! - **Unauthenticated.** The fragments are reassembled by
//!   `dtls13-fragment` as [`Protection::Unprotected`]: a fragment that
//!   disagrees with the bytes received replaces them (last writer wins)
//!   and is never an error. Fragments that claim another length or
//!   `message_seq` belong to another pending hello, so a forgery of
//!   another length cannot disturb the genuine hello.

use core::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use dtls13_codec::{HandshakeFragment, HandshakeType};
use dtls13_cookie::ClientAddress;
use dtls13_fragment::{Message, Protection, Push, Reassembler, ReassemblyLimits};

use crate::error::Error;

/// The bytes each pending hello is charged besides its claimed length:
/// everything but its body, measured with a counting allocator
/// (`tests/pool_memory.rs`) for the costliest hello (32 received ranges,
/// the most a message may have): the reassembler (its limits, its
/// message slot and ranges), the entries in the pool's maps and their
/// spare capacity, about 1.8 KB, rounded up. The body itself is the
/// claimed length, allocated (and zeroed) whole with the first fragment.
pub const ENTRY_OVERHEAD: usize = 2048;

/// Default [`PoolConfig::max_bytes`]: 1 MiB.
pub const DEFAULT_POOL_BYTES: usize = 1024 * 1024;
/// Default [`PoolConfig::max_bytes_per_address`]: 16 KiB.
pub const DEFAULT_POOL_BYTES_PER_ADDRESS: usize = 16 * 1024;
/// Default [`PoolConfig::max_hellos_per_address`]: 4 (a ClientHello1 and
/// a ClientHello2 may overlap in time, and forgeries of other lengths take
/// slots too).
pub const DEFAULT_POOL_HELLOS_PER_ADDRESS: usize = 4;
/// Default [`PoolConfig::max_hello_len`]: 8 KiB (docs/DESIGN.md §5.4 and
/// Q2).
pub const DEFAULT_POOL_HELLO_LEN: usize = 8 * 1024;
/// Default [`PoolConfig::min_hello_len`]: 256 bytes. Only a ClientHello
/// longer than the client's datagrams is fragmented, and a DTLS 1.3
/// ClientHello is rarely shorter than about 200 bytes (one X25519 share,
/// the suites, groups, signature algorithms and versions: 182 to 240 bytes
/// from OpenSSL 4.1.1 and the test client). Datagrams of 256 bytes are far
/// below every path's minimum (576 bytes for IPv4, 1280 for IPv6), so a
/// shorter hello in fragments is not a client's, while short claims are
/// the cheapest way to take room in the pool. The hellos that need the
/// pool (X25519MLKEM768: 1.4 KB and up) are far longer.
pub const DEFAULT_POOL_MIN_HELLO_LEN: usize = 256;
/// Default [`PoolConfig::lifetime`]: 10 s. A client resends its
/// ClientHello after 1, 3 and 7 s (RFC 9147 §5.8.2: 1 s, doubling), and
/// the fragments of every resend join the pending hello, so a hello whose
/// fragments are lost now and then still completes. The lifetime does not
/// raise the memory bound (the byte limits do that); it only says how
/// long a hello may wait when nothing presses on the pool.
pub const DEFAULT_POOL_LIFETIME: Duration = Duration::from_secs(10);

/// The longest lifetime accepted.
const MAX_LIFETIME: Duration = Duration::from_secs(60);

/// How long a pending hello is protected by its score: a hello still
/// pending after 2 s (a genuine one is usually whole within a round trip,
/// or waits for a retransmission) may be evicted for any new one, the
/// oldest first, so hellos that score high but never complete cannot hold
/// the pool for the whole lifetime.
pub const STALE_AFTER: Duration = Duration::from_secs(2);

/// The most ClientHello fragments taken from one datagram (honest clients
/// send one).
pub(crate) const MAX_FRAGMENTS_PER_DATAGRAM: usize = 8;

/// Bounds of the pending ClientHello pool
/// ([`Acceptor::with_pool_config`](crate::Acceptor::with_pool_config)).
/// Start from [`PoolConfig::default`] and assign fields.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolConfig {
    /// All pending hellos together, each charged its claimed length plus
    /// [`ENTRY_OVERHEAD`]. Default [`DEFAULT_POOL_BYTES`]. 0 turns the
    /// pool off: fragmented ClientHellos are then dropped.
    pub max_bytes: usize,
    /// The claimed lengths of the hellos of one address (IP and port)
    /// together. Default [`DEFAULT_POOL_BYTES_PER_ADDRESS`].
    pub max_bytes_per_address: usize,
    /// Pending hellos per address. Default
    /// [`DEFAULT_POOL_HELLOS_PER_ADDRESS`].
    pub max_hellos_per_address: usize,
    /// The longest fragmented ClientHello taken, at most
    /// [`MAX_CLIENT_HELLO_LEN`](crate::MAX_CLIENT_HELLO_LEN). Default
    /// [`DEFAULT_POOL_HELLO_LEN`].
    pub max_hello_len: usize,
    /// How long a hello stays from its first fragment (at most 60 s).
    /// Default [`DEFAULT_POOL_LIFETIME`].
    pub lifetime: Duration,
    /// The shortest fragmented ClientHello taken. Default
    /// [`DEFAULT_POOL_MIN_HELLO_LEN`].
    pub min_hello_len: usize,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_POOL_BYTES,
            max_bytes_per_address: DEFAULT_POOL_BYTES_PER_ADDRESS,
            max_hellos_per_address: DEFAULT_POOL_HELLOS_PER_ADDRESS,
            max_hello_len: DEFAULT_POOL_HELLO_LEN,
            lifetime: DEFAULT_POOL_LIFETIME,
            min_hello_len: DEFAULT_POOL_MIN_HELLO_LEN,
        }
    }
}

impl PoolConfig {
    /// Checks the bounds: a hello of `max_hello_len` must fit an address's
    /// share and the whole pool (unless the pool is off), and the lifetime
    /// must be 1 ms to 60 s.
    ///
    /// # Errors
    ///
    /// [`Error::Config`].
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_bytes == 0 {
            return Ok(());
        }
        if self.max_hello_len == 0 || self.max_hello_len > crate::MAX_CLIENT_HELLO_LEN {
            return Err(Error::Config("pool max_hello_len"));
        }
        if self.min_hello_len > self.max_hello_len {
            return Err(Error::Config("pool min_hello_len above max_hello_len"));
        }
        if self.max_hellos_per_address == 0 || self.max_bytes_per_address < self.max_hello_len {
            return Err(Error::Config("pool per-address limits below one hello"));
        }
        if self.max_bytes < self.max_hello_len.saturating_add(ENTRY_OVERHEAD) {
            return Err(Error::Config("pool max_bytes below one hello"));
        }
        if self.lifetime < Duration::from_millis(1) || self.lifetime > MAX_LIFETIME {
            return Err(Error::Config("pool lifetime"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    peer: ClientAddress,
    message_seq: u16,
    /// The claimed length.
    length: u32,
}

#[derive(Debug)]
struct Entry {
    key: Key,
    created: Instant,
    reassembler: Reassembler,
    /// Bytes of the datagrams that added to the hello: the anti-
    /// amplification budget of the reply (RFC 9147 §5.1).
    received: usize,
    /// The highest record sequence number that added to the hello.
    record_seq: u64,
    /// The score under which the hello is in `Pool::rank`.
    ranked: u32,
}

impl Entry {
    fn length(&self) -> usize {
        self.key.length as usize
    }

    fn cost(&self) -> usize {
        self.length().saturating_add(ENTRY_OVERHEAD)
    }

    /// The share of the hello received (the bytes held now: a
    /// conflicting fragment that replaced the message counts only for
    /// what it brought).
    fn score(&self) -> u32 {
        score(self.reassembler.received_bytes(), self.length())
    }
}

/// The eviction rank of a hello of `length` claimed bytes of which
/// `received` arrived: the bytes received per byte charged (`length +
/// ENTRY_OVERHEAD`), in units of 2^-20. What a sender pays (the bytes it
/// sends) against what the pool pays (the bytes it charges): a claim made
/// of few bytes ranks low, whatever its length, and to outrank a genuine
/// hello a forger must send about as much per byte charged as the client
/// did.
fn score(received: usize, length: usize) -> u32 {
    let r = received.min(length) as u64;
    let charged = length.saturating_add(ENTRY_OVERHEAD) as u64;
    u32::try_from((r << 20) / charged.max(1)).unwrap_or(u32::MAX)
}

#[derive(Debug, Default)]
struct AddressUse {
    /// Claimed bytes.
    bytes: usize,
    /// The ids of the address's hellos.
    hellos: Vec<u64>,
}

/// A whole ClientHello out of the pool.
#[derive(Debug)]
pub(crate) struct Completed {
    pub message: Message,
    /// The bytes of the datagrams that carried it.
    pub received: usize,
    /// The highest record sequence number among its records.
    pub record_seq: u64,
}

/// What the pool did with a fragment.
#[derive(Debug)]
pub(crate) enum Pooled {
    /// Kept (or already had); the hello is not whole yet.
    Pending,
    /// The hello is whole and left the pool.
    Complete(Completed),
    /// Not kept: over a limit or rejected by the reassembler.
    Refused,
}

/// The pool (see the module documentation).
#[derive(Debug)]
pub(crate) struct Pool {
    config: PoolConfig,
    limits: ReassemblyLimits,
    /// The hellos by id (ids grow, so a smaller id is an older hello).
    entries: HashMap<u64, Entry>,
    index: HashMap<Key, u64>,
    /// Ids in creation (and so expiry) order; ids already gone are
    /// skipped.
    order: VecDeque<u64>,
    /// (score, newest first): the global eviction order.
    rank: BTreeSet<(u32, Reverse<u64>)>,
    addresses: HashMap<ClientAddress, AddressUse>,
    next_id: u64,
    bytes: usize,
}

impl Pool {
    pub(crate) fn new(config: PoolConfig) -> Self {
        let limits = reassembly_limits(config.max_hello_len.max(1));
        Self {
            config,
            limits,
            entries: HashMap::new(),
            index: HashMap::new(),
            order: VecDeque::new(),
            rank: BTreeSet::new(),
            addresses: HashMap::new(),
            next_id: 0,
            bytes: 0,
        }
    }

    pub(crate) fn config(&self) -> &PoolConfig {
        &self.config
    }

    /// The bytes charged now (claimed lengths plus [`ENTRY_OVERHEAD`]).
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// The pending hellos.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Drops the hellos older than the lifetime, and gives back the
    /// memory of the maps once they are mostly empty (after a flood).
    pub(crate) fn expire(&mut self, now: Instant) {
        while let Some(&id) = self.order.front() {
            if let Some(e) = self.entries.get(&id) {
                if now.saturating_duration_since(e.created) < self.config.lifetime {
                    break;
                }
                self.remove(id);
            }
            self.order.pop_front();
        }
        self.shrink();
    }

    /// Whether hello `id` is past the time a hello normally needs, so that
    /// it may be evicted whatever its score.
    fn is_stale(&self, id: u64, now: Instant) -> bool {
        let protect = STALE_AFTER.min(self.config.lifetime);
        self.entries
            .get(&id)
            .is_some_and(|e| now.saturating_duration_since(e.created) >= protect)
    }

    /// Takes one ClientHello fragment that is not a whole hello from
    /// `peer`. `datagram_len` is charged to the hello's reply budget if
    /// the fragment adds bytes (pass 0 for the later fragments of one
    /// datagram).
    pub(crate) fn push(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        record_seq: u64,
        frag: &HandshakeFragment<'_>,
        datagram_len: usize,
    ) -> Pooled {
        self.expire(now);
        if self.config.max_bytes == 0 || frag.msg_type != HandshakeType::CLIENT_HELLO {
            return Pooled::Refused;
        }
        let length = frag.length as usize;
        // checked before anything is evicted for it
        let end = (frag.fragment_offset as usize).saturating_add(frag.fragment.len());
        if length == 0
            || length < self.config.min_hello_len
            || length > self.config.max_hello_len
            || end > length
        {
            return Pooled::Refused;
        }
        let key = Key {
            peer: *peer,
            message_seq: frag.message_seq,
            length: frag.length,
        };
        let (id, created) = match self.index.get(&key) {
            Some(&id) => (id, false),
            None => {
                if !self.make_room(key, score(frag.fragment.len(), length), now) {
                    return Pooled::Refused;
                }
                let Ok(reassembler) =
                    Reassembler::starting_at(self.limits.clone(), frag.message_seq)
                else {
                    return Pooled::Refused;
                };
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                let entry = Entry {
                    key,
                    created: now,
                    reassembler,
                    received: 0,
                    record_seq,
                    ranked: 0,
                };
                self.bytes = self.bytes.saturating_add(entry.cost());
                let usage = self.addresses.entry(*peer).or_default();
                usage.bytes = usage.bytes.saturating_add(length);
                usage.hellos.push(id);
                self.rank.insert((entry.ranked, Reverse(id)));
                self.entries.insert(id, entry);
                self.index.insert(key, id);
                self.order.push_back(id);
                self.compact();
                (id, true)
            }
        };
        let Some(entry) = self.entries.get_mut(&id) else {
            return Pooled::Refused;
        };
        let before = entry.ranked;
        match entry.reassembler.push(frag, Protection::Unprotected) {
            Ok(Push::Buffered { new_bytes, .. }) => {
                if new_bytes {
                    entry.received = entry.received.saturating_add(datagram_len);
                    entry.record_seq = entry.record_seq.max(record_seq);
                }
                let after = entry.score();
                if after != before {
                    entry.ranked = after;
                    self.rank.remove(&(before, Reverse(id)));
                    self.rank.insert((after, Reverse(id)));
                }
            }
            Ok(_) | Err(_) => {
                if created {
                    self.remove(id);
                }
                return Pooled::Refused;
            }
        }
        let Some(entry) = self.entries.get_mut(&id) else {
            return Pooled::Refused;
        };
        if !entry.reassembler.has_ready() {
            return Pooled::Pending;
        }
        let message = entry.reassembler.pop();
        let (received, record_seq) = (entry.received, entry.record_seq);
        self.remove(id);
        match message {
            Some(message) => Pooled::Complete(Completed {
                message,
                received,
                record_seq,
            }),
            None => Pooled::Refused,
        }
    }

    /// Evicts until a new hello `key`, whose first fragment scores
    /// `incoming`, fits; `false` (and nothing evicted for it) if it does
    /// not deserve the room. Hellos past [`STALE_AFTER`] go first, the
    /// oldest first; then the hello with the lowest score, the newest
    /// among equal scores, but only if it scores below the incoming
    /// fragment: a tie keeps the hello already there. First within the
    /// address, then in the whole pool.
    fn make_room(&mut self, key: Key, incoming: u32, now: Instant) -> bool {
        let length = key.length as usize;
        let cost = length.saturating_add(ENTRY_OVERHEAD);
        if cost > self.config.max_bytes || length > self.config.max_bytes_per_address {
            return false;
        }
        // decide first, evict after: a refused hello evicts nothing
        let mut victims: Vec<u64> = Vec::new();
        if let Some(usage) = self.addresses.get(&key.peer) {
            let mut count = usage.hellos.len();
            let mut bytes = usage.bytes;
            let mut candidates: Vec<u64> = usage.hellos.clone();
            while count >= self.config.max_hellos_per_address
                || bytes.saturating_add(length) > self.config.max_bytes_per_address
            {
                let Some(victim) = self.pick(&candidates, incoming, now) else {
                    return false;
                };
                candidates.retain(|&c| c != victim);
                count = count.saturating_sub(1);
                bytes = bytes.saturating_sub(self.entries.get(&victim).map_or(0, Entry::length));
                victims.push(victim);
            }
        }
        let mut freed: usize = victims
            .iter()
            .filter_map(|v| self.entries.get(v))
            .map(Entry::cost)
            .sum();
        let mut stale = self.order.iter().copied();
        let mut ranked = self.rank.iter().map(|&(s, Reverse(id))| (s, id));
        while self.bytes.saturating_sub(freed).saturating_add(cost) > self.config.max_bytes {
            // the oldest hellos past STALE_AFTER, then the lowest scores
            let next_stale = stale
                .by_ref()
                .find(|id| self.entries.contains_key(id) && !victims.contains(id));
            let victim = match next_stale.filter(|&id| self.is_stale(id, now)) {
                Some(id) => id,
                None => {
                    let Some((s, id)) = ranked.by_ref().find(|(_, id)| !victims.contains(id))
                    else {
                        return false;
                    };
                    if s >= incoming {
                        return false;
                    }
                    id
                }
            };
            freed = freed.saturating_add(self.entries.get(&victim).map_or(0, Entry::cost));
            victims.push(victim);
        }
        for v in victims {
            self.remove(v);
        }
        true
    }

    /// The hello among `candidates` to evict for a new one that scores
    /// `incoming`: the oldest stale one, else the lowest score (newest
    /// first among equals) if it scores below `incoming`.
    fn pick(&self, candidates: &[u64], incoming: u32, now: Instant) -> Option<u64> {
        if let Some(&id) = candidates
            .iter()
            .filter(|&&id| self.is_stale(id, now))
            .min()
        {
            return Some(id);
        }
        candidates
            .iter()
            .filter_map(|&id| self.entries.get(&id).map(|e| (e.ranked, Reverse(id))))
            .min()
            .filter(|&(s, _)| s < incoming)
            .map(|(_, Reverse(id))| id)
    }

    fn remove(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(&id) else {
            return;
        };
        self.index.remove(&entry.key);
        self.rank.remove(&(entry.ranked, Reverse(id)));
        self.bytes = self.bytes.saturating_sub(entry.cost());
        if let Some(usage) = self.addresses.get_mut(&entry.key.peer) {
            usage.bytes = usage.bytes.saturating_sub(entry.length());
            usage.hellos.retain(|&h| h != id);
            if usage.hellos.is_empty() {
                self.addresses.remove(&entry.key.peer);
            }
        }
    }

    /// Keeps `order` within a constant factor of the live entries (ids of
    /// completed hellos stay in it until they reach the front).
    fn compact(&mut self) {
        if self.order.len() > self.entries.len().saturating_mul(2).saturating_add(64) {
            let entries = &self.entries;
            self.order.retain(|id| entries.contains_key(id));
        }
    }

    /// Gives back the maps' memory when they hold far fewer hellos than
    /// their capacity (after a flood).
    fn shrink(&mut self) {
        fn spare(cap: usize, len: usize) -> bool {
            cap > len.saturating_mul(4).saturating_add(16)
        }
        if spare(self.entries.capacity(), self.entries.len()) {
            self.entries.shrink_to_fit();
        }
        if spare(self.index.capacity(), self.index.len()) {
            self.index.shrink_to_fit();
        }
        if spare(self.addresses.capacity(), self.addresses.len()) {
            self.addresses.shrink_to_fit();
        }
        if spare(self.order.capacity(), self.order.len()) {
            self.compact();
            self.order.shrink_to_fit();
        }
    }

    /// Checks the bookkeeping (tests).
    #[cfg(test)]
    fn check(&self) {
        let bytes: usize = self.entries.values().map(Entry::cost).sum();
        assert_eq!(bytes, self.bytes);
        assert!(self.bytes <= self.config.max_bytes);
        assert_eq!(self.index.len(), self.entries.len());
        assert_eq!(self.rank.len(), self.entries.len());
        for (id, e) in &self.entries {
            assert_eq!(self.index.get(&e.key), Some(id));
            assert_eq!(e.ranked, e.score());
            assert!(self.rank.contains(&(e.ranked, Reverse(*id))));
            assert!(e.reassembler.buffered_bytes() <= e.length());
        }
        for (peer, usage) in &self.addresses {
            let mine: Vec<&Entry> = self
                .entries
                .values()
                .filter(|e| e.key.peer == *peer)
                .collect();
            assert_eq!(mine.len(), usage.hellos.len());
            assert!(usage.hellos.len() <= self.config.max_hellos_per_address);
            assert_eq!(mine.iter().map(|e| e.length()).sum::<usize>(), usage.bytes);
            assert!(usage.bytes <= self.config.max_bytes_per_address);
        }
        assert_eq!(
            self.addresses
                .values()
                .map(|u| u.hellos.len())
                .sum::<usize>(),
            self.entries.len()
        );
    }
}

/// Reassembly limits that take one ClientHello of at most `max` bytes and
/// nothing else.
fn reassembly_limits(max: usize) -> ReassemblyLimits {
    let mut limits = ReassemblyLimits::default()
        .with_default_max_message_len(0)
        .with_max_buffered_bytes(max)
        .with_max_ahead_bytes(0)
        .with_max_messages_ahead(0);
    for t in [
        HandshakeType::CERTIFICATE,
        HandshakeType::SERVER_HELLO,
        HandshakeType::ENCRYPTED_EXTENSIONS,
        HandshakeType::CERTIFICATE_REQUEST,
        HandshakeType::NEW_SESSION_TICKET,
    ] {
        limits = limits.with_max_message_len(t, 0);
    }
    limits.with_max_message_len(HandshakeType::CLIENT_HELLO, max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    /// The defaults, but for hellos of any length.
    fn small() -> PoolConfig {
        PoolConfig {
            min_hello_len: 1,
            ..PoolConfig::default()
        }
    }

    fn peer(i: u16) -> ClientAddress {
        let a: SocketAddr = format!("192.0.2.1:{}", 1000 + i).parse().unwrap();
        ClientAddress::from(a)
    }

    fn frag(seq: u16, length: u32, offset: u32, bytes: &[u8]) -> HandshakeFragment<'_> {
        HandshakeFragment {
            msg_type: HandshakeType::CLIENT_HELLO,
            length,
            message_seq: seq,
            fragment_offset: offset,
            fragment: bytes,
        }
    }

    #[test]
    fn limits_are_valid() {
        assert!(reassembly_limits(8192).validate().is_ok());
        assert!(PoolConfig::default().validate().is_ok());
        let off = PoolConfig {
            max_bytes: 0,
            ..PoolConfig::default()
        };
        assert!(off.validate().is_ok());
        for bad in [
            PoolConfig {
                max_hello_len: 0,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_hello_len: crate::MAX_CLIENT_HELLO_LEN + 1,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_hellos_per_address: 0,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_bytes_per_address: 100,
                ..PoolConfig::default()
            },
            PoolConfig {
                max_bytes: 100,
                ..PoolConfig::default()
            },
            PoolConfig {
                lifetime: Duration::ZERO,
                ..PoolConfig::default()
            },
            PoolConfig {
                lifetime: Duration::from_secs(61),
                ..PoolConfig::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn two_fragments_make_a_hello() {
        let mut p = Pool::new(small());
        let now = Instant::now();
        let body: Vec<u8> = (0..100u8).collect();
        assert!(matches!(
            p.push(now, &peer(0), 7, &frag(0, 100, 50, &body[50..]), 80),
            Pooled::Pending
        ));
        p.check();
        assert_eq!(p.len(), 1);
        assert_eq!(p.bytes(), 100 + ENTRY_OVERHEAD);
        // a duplicate adds nothing and is not charged
        assert!(matches!(
            p.push(now, &peer(0), 9, &frag(0, 100, 50, &body[50..]), 80),
            Pooled::Pending
        ));
        let Pooled::Complete(c) = p.push(now, &peer(0), 8, &frag(0, 100, 0, &body[..50]), 70)
        else {
            panic!()
        };
        assert_eq!(c.message.body, body);
        assert_eq!(c.received, 150);
        assert_eq!(c.record_seq, 8);
        assert_eq!(p.len(), 0);
        assert_eq!(p.bytes(), 0);
        p.check();
    }

    #[test]
    fn another_length_is_another_hello() {
        let mut p = Pool::new(small());
        let now = Instant::now();
        let _ = p.push(now, &peer(0), 0, &frag(0, 100, 0, &[1; 50]), 60);
        let _ = p.push(now, &peer(0), 1, &frag(0, 120, 0, &[2; 60]), 60);
        p.check();
        assert_eq!(p.len(), 2);
        let Pooled::Complete(c) = p.push(now, &peer(0), 2, &frag(0, 100, 50, &[3; 50]), 60) else {
            panic!()
        };
        assert_eq!(&c.message.body[..50], &[1; 50]);
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn within_an_address_the_lowest_score_goes_first() {
        let mut p = Pool::new(small());
        let now = Instant::now();
        let has = |p: &Pool, seq: u16, len: u32| {
            p.index
                .keys()
                .any(|k| k.message_seq == seq && k.length == len)
        };
        // the genuine hello: 1000 of 1500 bytes received
        let _ = p.push(now, &peer(0), 0, &frag(0, 1500, 0, &[1; 1000]), 1100);
        // forgeries of other lengths, small: they fill the other three
        // slots, then lose to each other, never to the genuine hello
        for len in 2000..2010u32 {
            let _ = p.push(now, &peer(0), 0, &frag(0, len, 0, &[1; 10]), 30);
            p.check();
            assert!(has(&p, 0, 1500));
        }
        // three hellos that score as the genuine one push the forgeries out
        for seq in 1..4 {
            assert!(matches!(
                p.push(now, &peer(0), 0, &frag(seq, 1500, 0, &[1; 1000]), 1100),
                Pooled::Pending
            ));
        }
        // a fifth that scores the same is refused: a tie keeps the hellos
        // already there
        assert!(matches!(
            p.push(now, &peer(0), 0, &frag(4, 1500, 0, &[1; 1000]), 1100),
            Pooled::Refused
        ));
        // one that scores higher takes the room of the newest of the equal
        assert!(matches!(
            p.push(now, &peer(0), 0, &frag(5, 1500, 0, &[1; 1200]), 1300),
            Pooled::Pending
        ));
        assert!(has(&p, 0, 1500) && has(&p, 2, 1500) && !has(&p, 3, 1500));
        p.check();
        // after STALE_AFTER any hello may go, the oldest first
        let later = now + STALE_AFTER;
        assert!(matches!(
            p.push(later, &peer(0), 0, &frag(9, 300, 0, &[1; 1]), 30),
            Pooled::Pending
        ));
        assert!(!has(&p, 0, 1500));
        p.check();
    }

    #[test]
    fn per_address_and_global_eviction() {
        let config = PoolConfig {
            max_bytes: 3 * (1000 + ENTRY_OVERHEAD),
            max_bytes_per_address: 2000,
            max_hellos_per_address: 2,
            max_hello_len: 1000,
            lifetime: Duration::from_secs(5),
            min_hello_len: 1,
        };
        let has = |p: &Pool, i: u16, seq: u16| {
            p.index.contains_key(&Key {
                peer: peer(i),
                message_seq: seq,
                length: 1000,
            })
        };
        let mut p = Pool::new(config);
        let now = Instant::now();
        for seq in 0..3u16 {
            let _ = p.push(now, &peer(0), 0, &frag(seq, 1000, 0, &[1; 10]), 30);
            p.check();
        }
        // the third hello of the address scores the same: refused
        assert_eq!(p.len(), 2);
        assert!(has(&p, 0, 0) && has(&p, 0, 1) && !has(&p, 0, 2));
        // one that scores higher takes the slot of the newest
        let _ = p.push(now, &peer(0), 0, &frag(3, 1000, 0, &[1; 20]), 30);
        assert!(has(&p, 0, 0) && !has(&p, 0, 1) && has(&p, 0, 3));
        // two more addresses: the third fits, the fourth must score
        // higher than the lowest of all
        let _ = p.push(now, &peer(1), 0, &frag(0, 1000, 0, &[1; 10]), 30);
        assert_eq!(p.len(), 3);
        assert!(matches!(
            p.push(now, &peer(2), 0, &frag(0, 1000, 0, &[1; 10]), 30),
            Pooled::Refused
        ));
        let _ = p.push(now, &peer(2), 0, &frag(0, 1000, 0, &[1; 500]), 30);
        p.check();
        assert_eq!(p.len(), 3);
        assert!(has(&p, 2, 0) && !has(&p, 1, 0));
        // too long for the pool
        assert!(matches!(
            p.push(now, &peer(3), 0, &frag(0, 1001, 0, &[1; 10]), 30),
            Pooled::Refused
        ));
    }

    #[test]
    fn hellos_expire_from_their_first_fragment() {
        let mut p = Pool::new(small());
        let t0 = Instant::now();
        let _ = p.push(t0, &peer(0), 0, &frag(0, 100, 0, &[1; 10]), 30);
        // a trickle does not keep it alive
        let _ = p.push(
            t0 + Duration::from_millis(1500),
            &peer(0),
            0,
            &frag(0, 100, 10, &[1; 10]),
            30,
        );
        p.expire(t0 + Duration::from_millis(9999));
        assert_eq!(p.len(), 1);
        p.expire(t0 + Duration::from_secs(10));
        assert_eq!(p.len(), 0);
        assert_eq!(p.bytes(), 0);
        assert!(p.order.is_empty());
        assert!(p.rank.is_empty());
        p.check();
    }

    #[test]
    fn refused_fragments_leave_nothing() {
        let mut p = Pool::new(small());
        let now = Instant::now();
        // past the claimed length
        assert!(matches!(
            p.push(now, &peer(0), 0, &frag(0, 10, 5, &[1; 10]), 30),
            Pooled::Refused
        ));
        // empty or too long
        assert!(matches!(
            p.push(now, &peer(0), 0, &frag(0, 0, 0, &[]), 30),
            Pooled::Refused
        ));
        assert!(matches!(
            p.push(now, &peer(0), 0, &frag(0, 9000, 0, &[1]), 30),
            Pooled::Refused
        ));
        assert_eq!(p.len(), 0);
        assert_eq!(p.bytes(), 0);
        let off = PoolConfig {
            max_bytes: 0,
            ..PoolConfig::default()
        };
        let mut p = Pool::new(off);
        assert!(matches!(
            p.push(now, &peer(0), 0, &frag(0, 100, 0, &[1; 10]), 30),
            Pooled::Refused
        ));
    }

    #[test]
    fn order_stays_compact() {
        let mut p = Pool::new(small());
        let now = Instant::now();
        for i in 0..5000u16 {
            let _ = p.push(now, &peer(i), 0, &frag(0, 20, 0, &[1; 10]), 30);
            let _ = p.push(now, &peer(i), 0, &frag(0, 20, 10, &[1; 10]), 30);
        }
        assert_eq!(p.len(), 0);
        assert!(p.order.len() <= 64 + 1);
    }

    #[test]
    fn random_operations_keep_the_bounds() {
        // a small deterministic generator: the proptests in
        // tests/pool.rs go through the acceptor
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let config = PoolConfig {
            max_bytes: 6 * (300 + ENTRY_OVERHEAD),
            max_bytes_per_address: 500,
            max_hellos_per_address: 2,
            max_hello_len: 300,
            lifetime: Duration::from_millis(500),
            min_hello_len: 1,
        };
        let mut p = Pool::new(config);
        let mut now = Instant::now();
        let data = [7u8; 300];
        for _ in 0..20_000 {
            let r = next();
            now += Duration::from_millis(r % 7);
            let len = (r >> 8) as usize % 320 + 1;
            let off = (r >> 20) as usize % (len + 10);
            let n = (r >> 32) as usize % 200;
            let end = (off + n).min(data.len());
            let bytes = data.get(off..end).unwrap_or(&[]);
            let _ = p.push(
                now,
                &peer((r >> 40) as u16 % 8),
                r >> 48,
                &frag((r >> 56) as u16 % 3, len as u32, off as u32, bytes),
                n,
            );
            p.check();
        }
    }
}
