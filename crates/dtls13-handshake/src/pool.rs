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
//!   plus [`ENTRY_OVERHEAD`] bytes before anything is allocated. A
//!   fragment whose hello would not fit evicts pending hellos: first of
//!   its own address (at most [`PoolConfig::max_hellos_per_address`]
//!   hellos and [`PoolConfig::max_bytes_per_address`] claimed bytes per
//!   address), the one that received the fewest bytes first, so a forger
//!   who knows the address must send more than the genuine client did to
//!   push its hello out; then the oldest of any address
//!   ([`PoolConfig::max_bytes`] in all).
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

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use dtls13_codec::{HandshakeFragment, HandshakeType};
use dtls13_cookie::ClientAddress;
use dtls13_fragment::{Message, Protection, Push, Reassembler, ReassemblyLimits};

use crate::error::Error;

/// The bytes each pending hello is charged besides its claimed length:
/// the map entry, the reassembler and its bookkeeping (at most 32 byte
/// ranges), rounded up.
pub const ENTRY_OVERHEAD: usize = 1024;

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
/// Default [`PoolConfig::lifetime`]: 10 s. A client resends its
/// ClientHello after 1, 3 and 7 s (RFC 9147 §5.8.2: 1 s, doubling), and
/// the fragments of every resend join the pending hello, so a hello whose
/// fragments are lost now and then still completes. The lifetime does not
/// raise the memory bound (the byte limits do that); it only says how
/// long a hello may wait when nothing presses on the pool.
pub const DEFAULT_POOL_LIFETIME: Duration = Duration::from_secs(10);

/// The longest lifetime accepted.
const MAX_LIFETIME: Duration = Duration::from_secs(60);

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
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_POOL_BYTES,
            max_bytes_per_address: DEFAULT_POOL_BYTES_PER_ADDRESS,
            max_hellos_per_address: DEFAULT_POOL_HELLOS_PER_ADDRESS,
            max_hello_len: DEFAULT_POOL_HELLO_LEN,
            lifetime: DEFAULT_POOL_LIFETIME,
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
    id: u64,
    created: Instant,
    /// The claimed length of the hello.
    length: usize,
    reassembler: Reassembler,
    /// Bytes of the datagrams that added to the hello: the anti-
    /// amplification budget of the reply (RFC 9147 §5.1).
    received: usize,
    /// The highest record sequence number that added to the hello.
    record_seq: u64,
    /// Fragment bytes that added to the hello (the eviction order within
    /// an address).
    progress: usize,
}

impl Entry {
    fn cost(&self) -> usize {
        self.length.saturating_add(ENTRY_OVERHEAD)
    }
}

#[derive(Debug, Default)]
struct AddressUse {
    /// Claimed bytes.
    bytes: usize,
    /// The address's hellos, oldest first.
    hellos: Vec<(u64, Key)>,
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
    entries: HashMap<Key, Entry>,
    /// Every entry's (id, key), in creation (and so expiry) order; ids of
    /// entries already gone are skipped.
    order: VecDeque<(u64, Key)>,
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
            order: VecDeque::new(),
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

    /// Drops the hellos older than the lifetime.
    pub(crate) fn expire(&mut self, now: Instant) {
        while let Some(&(id, key)) = self.order.front() {
            match self.entries.get(&key) {
                Some(e) if e.id == id => {
                    if now.saturating_duration_since(e.created) < self.config.lifetime {
                        break;
                    }
                    self.remove(key);
                }
                _ => {}
            }
            self.order.pop_front();
        }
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
        if length == 0 || length > self.config.max_hello_len || end > length {
            return Pooled::Refused;
        }
        let key = Key {
            peer: *peer,
            message_seq: frag.message_seq,
            length: frag.length,
        };
        let created = if self.entries.contains_key(&key) {
            false
        } else {
            if !self.make_room(key) {
                return Pooled::Refused;
            }
            let Ok(reassembler) = Reassembler::starting_at(self.limits.clone(), frag.message_seq)
            else {
                return Pooled::Refused;
            };
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            let entry = Entry {
                id,
                created: now,
                length,
                reassembler,
                received: 0,
                record_seq,
                progress: 0,
            };
            self.bytes = self.bytes.saturating_add(entry.cost());
            let usage = self.addresses.entry(*peer).or_default();
            usage.bytes = usage.bytes.saturating_add(length);
            usage.hellos.push((id, key));
            self.entries.insert(key, entry);
            self.order.push_back((id, key));
            self.compact();
            true
        };
        let Some(entry) = self.entries.get_mut(&key) else {
            return Pooled::Refused;
        };
        match entry.reassembler.push(frag, Protection::Unprotected) {
            Ok(Push::Buffered { new_bytes, .. }) => {
                if new_bytes {
                    entry.received = entry.received.saturating_add(datagram_len);
                    entry.record_seq = entry.record_seq.max(record_seq);
                    entry.progress = entry.progress.saturating_add(frag.fragment.len());
                }
            }
            Ok(_) | Err(_) => {
                if created {
                    self.remove(key);
                }
                return Pooled::Refused;
            }
        }
        if !entry.reassembler.has_ready() {
            return Pooled::Pending;
        }
        let message = entry.reassembler.pop();
        let (received, record_seq) = (entry.received, entry.record_seq);
        self.remove(key);
        match message {
            Some(message) => Pooled::Complete(Completed {
                message,
                received,
                record_seq,
            }),
            None => Pooled::Refused,
        }
    }

    /// Evicts until a new hello `key` fits: first the hellos of its
    /// address that received the fewest bytes (the oldest of those), then
    /// the oldest of any address.
    fn make_room(&mut self, key: Key) -> bool {
        let length = key.length as usize;
        let cost = length.saturating_add(ENTRY_OVERHEAD);
        if cost > self.config.max_bytes || length > self.config.max_bytes_per_address {
            return false;
        }
        while let Some(usage) = self.addresses.get(&key.peer) {
            let full = usage.hellos.len() >= self.config.max_hellos_per_address
                || usage.bytes.saturating_add(length) > self.config.max_bytes_per_address;
            if !full {
                break;
            }
            let entries = &self.entries;
            let Some(&(_, victim)) = usage
                .hellos
                .iter()
                .min_by_key(|(id, k)| (entries.get(k).map_or(0, |e| e.progress), *id))
            else {
                break;
            };
            self.remove(victim);
        }
        while self.bytes.saturating_add(cost) > self.config.max_bytes {
            let Some((id, old)) = self.order.pop_front() else {
                return false;
            };
            if self.entries.get(&old).is_some_and(|e| e.id == id) {
                self.remove(old);
            }
        }
        true
    }

    fn remove(&mut self, key: Key) {
        let Some(entry) = self.entries.remove(&key) else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(entry.cost());
        if let Some(usage) = self.addresses.get_mut(&key.peer) {
            usage.bytes = usage.bytes.saturating_sub(entry.length);
            usage.hellos.retain(|&(id, _)| id != entry.id);
            if usage.hellos.is_empty() {
                self.addresses.remove(&key.peer);
            }
        }
    }

    /// Keeps `order` within a constant factor of the live entries (ids of
    /// completed hellos stay in it until they reach the front).
    fn compact(&mut self) {
        if self.order.len() > self.entries.len().saturating_mul(2).saturating_add(64) {
            let entries = &self.entries;
            self.order
                .retain(|(id, key)| entries.get(key).is_some_and(|e| e.id == *id));
        }
    }

    /// Checks the bookkeeping (tests).
    #[cfg(test)]
    fn check(&self) {
        let bytes: usize = self.entries.values().map(Entry::cost).sum();
        assert_eq!(bytes, self.bytes);
        assert!(self.bytes <= self.config.max_bytes);
        for (peer, usage) in &self.addresses {
            let mine: Vec<&Entry> = self
                .entries
                .iter()
                .filter(|(k, _)| k.peer == *peer)
                .map(|(_, e)| e)
                .collect();
            assert_eq!(mine.len(), usage.hellos.len());
            assert!(usage.hellos.len() <= self.config.max_hellos_per_address);
            assert_eq!(mine.iter().map(|e| e.length).sum::<usize>(), usage.bytes);
            assert!(usage.bytes <= self.config.max_bytes_per_address);
        }
        assert_eq!(
            self.addresses
                .values()
                .map(|u| u.hellos.len())
                .sum::<usize>(),
            self.entries.len()
        );
        for e in self.entries.values() {
            assert!(e.reassembler.buffered_bytes() <= e.length);
        }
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
        let mut p = Pool::new(PoolConfig::default());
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
        let mut p = Pool::new(PoolConfig::default());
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
    fn within_an_address_the_least_progress_goes_first() {
        let mut p = Pool::new(PoolConfig::default());
        let now = Instant::now();
        // the genuine hello: 1000 bytes received
        let _ = p.push(now, &peer(0), 0, &frag(0, 1500, 0, &[1; 1000]), 1100);
        // forgeries of other lengths, small
        for len in 2000..2010u32 {
            let _ = p.push(now, &peer(0), 0, &frag(0, len, 0, &[1; 10]), 30);
            p.check();
            assert!(p.entries.keys().any(|k| k.length == 1500));
        }
        // a forger who sends more than the genuine client did wins
        for len in 3000..3004u32 {
            let _ = p.push(now, &peer(0), 0, &frag(0, len, 0, &[1; 1001]), 1100);
        }
        assert!(!p.entries.keys().any(|k| k.length == 1500));
        p.check();
    }

    #[test]
    fn per_address_and_global_eviction() {
        let config = PoolConfig {
            max_bytes: 3 * (1000 + ENTRY_OVERHEAD),
            max_bytes_per_address: 2000,
            max_hellos_per_address: 2,
            max_hello_len: 1000,
            lifetime: Duration::from_secs(2),
        };
        let key = |i, seq| Key {
            peer: peer(i),
            message_seq: seq,
            length: 1000,
        };
        let mut p = Pool::new(config);
        let now = Instant::now();
        for seq in 0..3u16 {
            let _ = p.push(now, &peer(0), 0, &frag(seq, 1000, 0, &[1; 10]), 30);
            p.check();
        }
        // the third hello of the address evicted its first (same progress)
        assert_eq!(p.len(), 2);
        assert!(!p.entries.contains_key(&key(0, 0)));
        // two more addresses: the oldest of all goes
        let _ = p.push(now, &peer(1), 0, &frag(0, 1000, 0, &[1; 10]), 30);
        let _ = p.push(now, &peer(2), 0, &frag(0, 1000, 0, &[1; 10]), 30);
        p.check();
        assert_eq!(p.len(), 3);
        assert!(!p.entries.contains_key(&key(0, 1)));
        // too long for the pool
        assert!(matches!(
            p.push(now, &peer(3), 0, &frag(0, 1001, 0, &[1; 10]), 30),
            Pooled::Refused
        ));
    }

    #[test]
    fn hellos_expire_from_their_first_fragment() {
        let mut p = Pool::new(PoolConfig::default());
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
        p.check();
    }

    #[test]
    fn refused_fragments_leave_nothing() {
        let mut p = Pool::new(PoolConfig::default());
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
        let mut p = Pool::new(PoolConfig::default());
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
