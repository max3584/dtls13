//! The pool of pending ClientHellos: fragments of ClientHellos that came
//! in several records (a hybrid key share makes a ClientHello larger than
//! many paths' MTU, docs/DESIGN.md §7.2), kept until the hello is whole.
//!
//! This is the one piece of state the acceptor keeps before a client's
//! address is validated, so everything about it is bounded and nothing
//! about it is trusted (docs/DESIGN.md §5.4, §7, "As implemented (M10)"
//! and "As implemented (streaming)"):
//!
//! - **Two ways to hold a hello.** A ClientHello1 that will get a
//!   HelloRetryRequest anyway ([`CookiePolicy::Always`](crate::handshake::CookiePolicy),
//!   or [`accept_requiring_cookie`](crate::handshake::Acceptor::accept_requiring_cookie))
//!   is *streamed* ([`PoolConfig::streaming`]): its fragments are taken in
//!   order into running hashes and a parser that keeps only what the
//!   HelloRetryRequest and the cookie need, so a pending hello costs a
//!   bounded few hundred bytes plus its hash contexts, whatever its
//!   length (`stream.rs`). Fragments past the bytes taken are dropped
//!   (up to [`PoolTuning::max_out_of_order_bytes`] are held), and the
//!   client's retransmission fills the gap. Every other hello (a
//!   ClientHello2, whose key share is used, or any hello under
//!   [`CookiePolicy::WhenNeeded`](crate::handshake::CookiePolicy)) is *buffered*
//!   whole as in M10: charged its claimed length plus [`ENTRY_OVERHEAD`].
//! - **A reserve for ClientHello2.** The pool remembers the addresses it
//!   sent a HelloRetryRequest to ([`PoolTuning::hrr_cache_size`],
//!   [`PoolTuning::hrr_cache_lifetime`]); their next fragmented hello is
//!   buffered (it is most likely the ClientHello2) in a part of the budget
//!   ([`PoolTuning::reserved_bytes`], a quarter by default) that other hellos
//!   cannot take.
//! - **Bounded memory.** Each pending hello is charged before anything is
//!   allocated for it, within its share of [`PoolConfig::max_bytes`] and
//!   [`PoolTuning::max_hellos_per_address`] hellos and
//!   [`PoolTuning::max_bytes_per_address`] claimed bytes per address. To
//!   find room, a new hello may evict, first within its address, then in
//!   its share, any hello older than [`PoolTuning::stale_after`] (the
//!   oldest first), else the hello that received the fewest bytes per
//!   byte it is charged, and only if it received fewer than the new
//!   hello's first fragment. A tie keeps the hello already there. Claims
//!   below [`PoolTuning::min_hello_len`] are refused. A hello lives at
//!   most [`PoolConfig::lifetime`] after the last fragment that brought
//!   new bytes (a keepalive), and at most [`PoolTuning::max_lifetime`]
//!   from its first fragment.
//! - **No reply** before a hello is whole, but for the optional ACK of
//!   [`PoolTuning::ack_requests`]; a whole hello is then answered exactly
//!   as an unfragmented one would be (a HelloRetryRequest, a connection
//!   after a valid cookie, an alert), within three times the bytes of the
//!   datagrams that carried it, less any ACK sent (RFC 9147 §5.1).
//! - **Unauthenticated.** A buffered hello is reassembled by
//!   `dtls13::fragment` as [`Protection::Unprotected`] (last writer wins,
//!   never an error); a streamed one takes each byte once (first writer
//!   wins) and drops the hello at the first byte the codec would refuse.
//!   Fragments that claim another length or `message_seq` belong to
//!   another pending hello.

use core::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::time::{Duration, Instant};

use crate::codec::{HandshakeFragment, HandshakeType};
use crate::cookie::ClientAddress;
use crate::fragment::{Message, Protection, Push, Reassembler, ReassemblyLimits};

use crate::handshake::error::Error;
use crate::handshake::stream::{
    COOKIE_CHARGE, INFO_CHARGE, StreamHello, StreamSetup, StreamedHello, contexts_charge,
};

/// The bytes each buffered pending hello is charged besides its claimed
/// length: everything but its body, measured (`tests/pool_memory.rs`, the
/// larger of a counting allocator's and glibc's figures) for the costliest
/// hello (32 received ranges, the most a message may have): the
/// reassembler (its limits, its message slot and ranges), the entry and
/// its places in the pool's maps, about 1.4 KB. The body itself is the
/// claimed length, allocated (and zeroed) whole with the first fragment.
/// (2 KiB in M10, when the pool kept a map more and unboxed entries.)
pub const ENTRY_OVERHEAD: usize = 1536;

/// The bytes each streamed pending hello is charged besides its parser and
/// hash contexts ([`stream_charge`]): the entry and its places in the
/// pool's maps and sets, with the maps' spare capacity. Measured
/// (`tests/pool_memory.rs`, glibc's heap statistics, so the provider's C
/// allocations count too) with the parser at 1.6 to 1.9 KB in all,
/// depending on how full the maps are; a buffered hello pays the same
/// within [`ENTRY_OVERHEAD`].
const STREAM_ENTRY_OVERHEAD: usize = 576;

/// The most out-of-order fragments a streamed hello holds.
const MAX_HELD: usize = 2;
/// The most record numbers a streamed hello remembers for an ACK.
pub(crate) const MAX_ACKED: usize = 8;

/// Default [`PoolConfig::max_bytes`]: 2 MiB. A quarter of it is kept for
/// ClientHello2s ([`PoolTuning::reserved_bytes`]).
pub const DEFAULT_POOL_BYTES: usize = 2 * 1024 * 1024;
/// Default [`PoolTuning::max_bytes_per_address`]: 16 KiB.
pub const DEFAULT_POOL_BYTES_PER_ADDRESS: usize = 16 * 1024;
/// Default [`PoolTuning::max_hellos_per_address`]: 4 (a ClientHello1 and
/// a ClientHello2 may overlap in time, and forgeries of other lengths take
/// slots too).
pub const DEFAULT_POOL_HELLOS_PER_ADDRESS: usize = 4;
/// Default [`PoolTuning::max_hello_len`]: 8 KiB (docs/DESIGN.md §5.4 and
/// Q2).
pub const DEFAULT_POOL_HELLO_LEN: usize = 8 * 1024;
/// Default [`PoolTuning::min_hello_len`]: 256 bytes. Only a ClientHello
/// longer than the client's datagrams is fragmented, and a DTLS 1.3
/// ClientHello is rarely shorter than about 200 bytes (one X25519 share,
/// the suites, groups, signature algorithms and versions: 182 to 240 bytes
/// from OpenSSL 4.1.1 and the test client). Datagrams of 256 bytes are far
/// below every path's minimum (576 bytes for IPv4, 1280 for IPv6), so a
/// shorter hello in fragments is not a client's, while short claims are
/// the cheapest way to take room in the pool. The hellos that need the
/// pool (X25519MLKEM768: 1.4 KB and up) are far longer.
pub const DEFAULT_POOL_MIN_HELLO_LEN: usize = 256;
/// Default [`PoolConfig::lifetime`]: 5 s without new bytes, a keepalive.
/// Longer than a client's first two retransmission intervals (1 and 2 s,
/// RFC 9147 §5.8.2), whose fragments bring the missing bytes; a hello
/// dropped for idleness is rebuilt by the next whole retransmission. A
/// hello lives at most four times that from its first fragment
/// ([`PoolTuning::max_lifetime`]). The lifetime does not raise the memory
/// bound (the budget does that); it only says how long a hello may wait
/// when nothing presses on the pool.
pub const DEFAULT_POOL_LIFETIME: Duration = Duration::from_secs(5);
/// Default [`PoolTuning::stale_after`]: 2 s from the first fragment. A
/// genuine hello is usually whole within a round trip, or waits for a
/// retransmission; a hello still pending after 2 s may be evicted for any
/// new one, the oldest first, so hellos that score high but never
/// complete cannot hold the pool for the whole lifetime.
pub const STALE_AFTER: Duration = Duration::from_secs(2);
/// Default [`PoolTuning::max_out_of_order_bytes`]: 64 bytes. A streamed
/// hello takes its bytes in order; a fragment past them is dropped, and
/// the client's retransmission brings it again, unless it fits here.
/// OpenSSL 4.1.1 at a 1500-byte MTU sends its hybrid ClientHello1 as 1472
/// bytes and a tail of 33, which this holds if the tail comes first (a
/// reordering, or the first datagram lost).
pub const DEFAULT_POOL_OUT_OF_ORDER_BYTES: usize = 64;
/// Default [`PoolTuning::hrr_cache_lifetime`]: 30 s, the default lifetime
/// of a cookie (`dtls13::cookie`): a ClientHello2 after that would carry an
/// expired cookie anyway.
pub const DEFAULT_HRR_CACHE_LIFETIME: Duration = Duration::from_secs(30);
/// The pool bytes per remembered address when
/// [`PoolTuning::hrr_cache_size`] is derived from the budget: 512, so
/// 4096 addresses (64 KiB) for the default 2 MiB.
const BYTES_PER_CACHED_ADDRESS: usize = 512;

/// The longest lifetime and idle timeout accepted.
const MAX_LIFETIME: Duration = Duration::from_secs(60);
/// The longest [`PoolTuning::hrr_cache_lifetime`] accepted.
const MAX_HRR_CACHE_LIFETIME: Duration = Duration::from_secs(300);
/// The largest [`PoolTuning::hrr_cache_size`] accepted.
const MAX_HRR_CACHE_SIZE: usize = 1 << 20;

/// The most ClientHello fragments taken from one datagram (honest clients
/// send one).
pub(crate) const MAX_FRAGMENTS_PER_DATAGRAM: usize = 8;

/// The pending ClientHello pool
/// ([`Acceptor::with_pool_config`](crate::handshake::Acceptor::with_pool_config)):
/// like a SYN backlog, a few settings. **Most users never need anything
/// but [`max_bytes`](Self::max_bytes)**: everything else is derived from
/// it or has a default that suits every budget; the knobs for experts are
/// in [`tuning`](Self::tuning). Start from [`PoolConfig::default`] and
/// assign fields. Every field is a plain number, flag or [`Duration`], so
/// that a configuration file can carry it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolConfig {
    /// The memory budget: all pending hellos together, each charged what
    /// it holds (see [`streaming`](Self::streaming) and
    /// [`ENTRY_OVERHEAD`]). A quarter of it is kept for ClientHello2s, and the
    /// address cache scales with it (see [`PoolTuning`]). Default
    /// [`DEFAULT_POOL_BYTES`]. 0 turns the pool off: fragmented
    /// ClientHellos are then dropped.
    pub max_bytes: usize,
    /// Stream ClientHello1s that will get a HelloRetryRequest anyway
    /// (under [`CookiePolicy::Always`](crate::handshake::CookiePolicy), and from
    /// [`accept_requiring_cookie`](crate::handshake::Acceptor::accept_requiring_cookie))
    /// instead of buffering them: a few hundred bytes of state each
    /// instead of the whole hello (docs/DESIGN.md §7, "As implemented
    /// (streaming)"). Default on. Needs the address cache
    /// ([`PoolTuning::hrr_cache_size`] not 0).
    pub streaming: bool,
    /// How long a pending hello waits for its next new bytes, a keepalive
    /// (1 ms to 60 s). Default [`DEFAULT_POOL_LIFETIME`].
    pub lifetime: Duration,
    /// Advanced settings, for experts: their defaults are derived from
    /// the budget and the lifetime.
    pub tuning: PoolTuning,
}

/// The advanced settings of the pool ([`PoolConfig::tuning`]). The
/// defaults are derived from [`PoolConfig::max_bytes`] and
/// [`PoolConfig::lifetime`] where it makes sense (`None`), so that
/// changing only the budget scales everything consistently; set a field
/// only after reading docs/DESIGN.md §7, "As implemented (streaming)".
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolTuning {
    /// The part of the budget kept for buffered hellos from addresses the
    /// acceptor recently sent a HelloRetryRequest to (their
    /// ClientHello2s): other hellos cannot take it. `None`: a quarter of
    /// the budget (none if that cannot hold a hello of `max_hello_len`);
    /// `Some(0)`: no reserve.
    pub reserved_bytes: Option<usize>,
    /// The claimed lengths of the hellos of one address (IP and port)
    /// together. Default [`DEFAULT_POOL_BYTES_PER_ADDRESS`].
    pub max_bytes_per_address: usize,
    /// Pending hellos per address. Default
    /// [`DEFAULT_POOL_HELLOS_PER_ADDRESS`].
    pub max_hellos_per_address: usize,
    /// The longest fragmented ClientHello taken, at most
    /// [`MAX_CLIENT_HELLO_LEN`](crate::handshake::MAX_CLIENT_HELLO_LEN). Default
    /// [`DEFAULT_POOL_HELLO_LEN`].
    pub max_hello_len: usize,
    /// The shortest fragmented ClientHello taken. Default
    /// [`DEFAULT_POOL_MIN_HELLO_LEN`].
    pub min_hello_len: usize,
    /// How long a hello stays from its first fragment, however many
    /// follow (at most 60 s). `None`: four times [`PoolConfig::lifetime`]
    /// (a hello that keeps making progress, lost fragments resent over
    /// several retransmissions, completes).
    pub max_lifetime: Option<Duration>,
    /// After how long from its first fragment a hello may be evicted for
    /// any new one, whatever it received (at most 60 s). Default
    /// [`STALE_AFTER`].
    pub stale_after: Duration,
    /// Bytes of fragments past the bytes taken that a streamed hello holds
    /// until the gap is filled (at most `max_hello_len`). Default
    /// [`DEFAULT_POOL_OUT_OF_ORDER_BYTES`]; 0 drops every such fragment.
    pub max_out_of_order_bytes: usize,
    /// When a fragment past a gap arrives for a streamed hello, send an
    /// ACK (RFC 9147 §7) of the ClientHello records taken so far, so that
    /// the client resends the rest at once (RFC 9147 §7.3) instead of on
    /// its timer. The ACKs to a hello stay within the bytes its datagrams
    /// brought. Default off (docs/DESIGN.md §7, "As implemented
    /// (streaming)").
    pub ack_requests: bool,
    /// Addresses remembered after a HelloRetryRequest, 16 bytes each,
    /// allocated with the pool and part of the budget. `None`: one per 512
    /// bytes of the budget (4096, 64 KiB, for the default); `Some(0)`:
    /// none, no reserve, and no streaming (a streamed ClientHello2 is
    /// recovered through the table).
    pub hrr_cache_size: Option<usize>,
    /// How long an address is remembered after a HelloRetryRequest (at
    /// most 300 s). Default [`DEFAULT_HRR_CACHE_LIFETIME`].
    pub hrr_cache_lifetime: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_POOL_BYTES,
            streaming: true,
            lifetime: DEFAULT_POOL_LIFETIME,
            tuning: PoolTuning::default(),
        }
    }
}

impl Default for PoolTuning {
    fn default() -> Self {
        Self {
            reserved_bytes: None,
            max_bytes_per_address: DEFAULT_POOL_BYTES_PER_ADDRESS,
            max_hellos_per_address: DEFAULT_POOL_HELLOS_PER_ADDRESS,
            max_hello_len: DEFAULT_POOL_HELLO_LEN,
            min_hello_len: DEFAULT_POOL_MIN_HELLO_LEN,
            max_lifetime: None,
            stale_after: STALE_AFTER,
            max_out_of_order_bytes: DEFAULT_POOL_OUT_OF_ORDER_BYTES,
            ack_requests: false,
            hrr_cache_size: None,
            hrr_cache_lifetime: DEFAULT_HRR_CACHE_LIFETIME,
        }
    }
}

/// Every setting with the derived ones filled in.
#[derive(Clone, Debug)]
struct Resolved {
    max_bytes: usize,
    reserved_bytes: usize,
    max_bytes_per_address: usize,
    max_hellos_per_address: usize,
    max_hello_len: usize,
    min_hello_len: usize,
    /// From the first fragment.
    lifetime: Duration,
    /// From the last new bytes.
    idle_timeout: Duration,
    stale_after: Duration,
    streaming: bool,
    max_out_of_order_bytes: usize,
    ack_requests: bool,
    hrr_cache_size: usize,
    hrr_cache_lifetime: Duration,
}

impl PoolConfig {
    /// The bytes kept for ClientHello2s, derived or set.
    pub fn effective_reserved_bytes(&self) -> usize {
        if self.effective_hrr_cache_size() == 0 {
            return 0;
        }
        match self.tuning.reserved_bytes {
            Some(r) => r,
            None => {
                // a quarter: blocking ClientHello2s then costs about what
                // blocking ClientHello1s does (docs/DESIGN.md §7, "As
                // implemented (streaming)")
                let quarter = self.max_bytes / 4;
                let one = self.tuning.max_hello_len.saturating_add(ENTRY_OVERHEAD);
                let table = self.effective_hrr_cache_size().div_ceil(WAYS) * WAYS * CACHE_SLOT;
                if quarter < one || self.max_bytes - quarter < one.saturating_add(table) {
                    0
                } else {
                    quarter
                }
            }
        }
    }

    /// The addresses remembered after a HelloRetryRequest, derived or set.
    pub fn effective_hrr_cache_size(&self) -> usize {
        if self.max_bytes == 0 {
            return 0;
        }
        self.tuning
            .hrr_cache_size
            .unwrap_or((self.max_bytes / BYTES_PER_CACHED_ADDRESS).min(MAX_HRR_CACHE_SIZE))
    }

    /// The longest a hello stays from its first fragment, derived or set.
    pub fn effective_max_lifetime(&self) -> Duration {
        self.tuning
            .max_lifetime
            .unwrap_or(self.lifetime.saturating_mul(4).min(MAX_LIFETIME))
    }

    fn resolve(&self) -> Resolved {
        let t = &self.tuning;
        Resolved {
            max_bytes: self.max_bytes,
            reserved_bytes: self.effective_reserved_bytes().min(self.max_bytes),
            max_bytes_per_address: t.max_bytes_per_address,
            max_hellos_per_address: t.max_hellos_per_address,
            max_hello_len: t.max_hello_len,
            min_hello_len: t.min_hello_len,
            lifetime: self.effective_max_lifetime(),
            idle_timeout: self.lifetime,
            stale_after: t.stale_after,
            // a streamed ClientHello2 is recovered through the cache
            streaming: self.streaming && self.effective_hrr_cache_size() > 0,
            max_out_of_order_bytes: t.max_out_of_order_bytes,
            ack_requests: t.ack_requests,
            hrr_cache_size: self.effective_hrr_cache_size(),
            hrr_cache_lifetime: t.hrr_cache_lifetime,
        }
    }

    /// Checks the settings: a buffered hello of `max_hello_len` must fit an
    /// address's share, the reserve (if any) and the rest of the budget
    /// (unless the pool is off); the times must be within their ranges.
    ///
    /// # Errors
    ///
    /// [`Error::Config`].
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_bytes == 0 {
            return Ok(());
        }
        let t = &self.tuning;
        if t.max_hello_len == 0 || t.max_hello_len > crate::handshake::MAX_CLIENT_HELLO_LEN {
            return Err(Error::Config("pool max_hello_len"));
        }
        if t.min_hello_len > t.max_hello_len {
            return Err(Error::Config("pool min_hello_len above max_hello_len"));
        }
        if t.max_hellos_per_address == 0 || t.max_bytes_per_address < t.max_hello_len {
            return Err(Error::Config("pool per-address limits below one hello"));
        }
        let one = t.max_hello_len.saturating_add(ENTRY_OVERHEAD);
        let reserved = self.effective_reserved_bytes();
        let table = self.effective_hrr_cache_size().div_ceil(WAYS) * WAYS * CACHE_SLOT;
        if reserved > self.max_bytes
            || self.max_bytes - reserved < one.saturating_add(table)
            || (reserved != 0 && reserved < one)
        {
            return Err(Error::Config(
                "pool max_bytes or reserved_bytes below one hello",
            ));
        }
        let ms = Duration::from_millis(1);
        if self.lifetime < ms || self.lifetime > MAX_LIFETIME {
            return Err(Error::Config("pool lifetime"));
        }
        let max = self.effective_max_lifetime();
        if max < ms || max > MAX_LIFETIME {
            return Err(Error::Config("pool max_lifetime"));
        }
        if t.stale_after > MAX_LIFETIME {
            return Err(Error::Config("pool stale_after"));
        }
        if t.max_out_of_order_bytes > t.max_hello_len {
            return Err(Error::Config("pool max_out_of_order_bytes"));
        }
        if self.effective_hrr_cache_size() > MAX_HRR_CACHE_SIZE
            || t.hrr_cache_lifetime > MAX_HRR_CACHE_LIFETIME
        {
            return Err(Error::Config("pool hrr_cache_size or hrr_cache_lifetime"));
        }
        Ok(())
    }
}

/// The bytes of a streamed hello's state besides its hash contexts and
/// names: the boxed [`Streamed`] (with its parser) and the allocator's
/// overhead.
const STREAMED_BOX: usize = core::mem::size_of::<Streamed>() + 32;
/// What an ACK state costs (with `ack_requests`).
const ACK_CHARGE: usize = core::mem::size_of::<AckState>() + 32;
/// What the held state costs besides its bytes, on first use.
const HELD_CHARGE: usize = core::mem::size_of::<HeldState>() + 64;

/// What a new streamed hello with this setup is charged, the same for every
/// streamed hello of the acceptor whatever it receives (so that a new
/// hello and those in the pool are ranked by the same measure): its state
/// with every hash context it may hold at once, the names kept for a
/// `ChooseConfig`, its place in the pool, and the ACK state. A cookie
/// extension and bytes held out of order are charged when they appear.
pub(crate) fn stream_charge(setup: &StreamSetup, ack: bool) -> usize {
    let info = if setup.is_fixed() { 0 } else { INFO_CHARGE };
    let ack = if ack { ACK_CHARGE } else { 0 };
    STREAMED_BOX + contexts_charge(setup.is_fixed()) + info + STREAM_ENTRY_OVERHEAD + ack
}

// ------------------------------------------------------------------ cache

/// The addresses the acceptor recently sent a HelloRetryRequest to: a
/// fixed table of 4-way sets, each slot the pool's 64-bit keyed hash of
/// the address (SipHash with a random key, so the sets cannot be aimed at)
/// and the time, the oldest of a set replaced first. Allocated once and
/// charged to the budget ([`CACHE_SLOT`] bytes a slot); never allocates
/// after (the stateless path of an unfragmented hello writes to it).
#[derive(Debug)]
struct HrrCache {
    slots: Vec<(u64, u64)>,
    base: Option<Instant>,
    lifetime_ms: u64,
}

const WAYS: usize = 4;
/// The bit of a slot's time that marks a strong entry.
const STRONG: u64 = 1 << 63;
/// The bytes of one slot of the address table.
pub(crate) const CACHE_SLOT: usize = 16;

impl HrrCache {
    fn new(size: usize, lifetime: Duration) -> Self {
        let size = size.div_ceil(WAYS) * WAYS;
        Self {
            slots: vec![(0, 0); size],
            base: None,
            lifetime_ms: u64::try_from(lifetime.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Milliseconds since the first use, plus one (0 marks an empty slot).
    fn stamp(&mut self, now: Instant) -> u64 {
        let base = *self.base.get_or_insert(now);
        u64::try_from(now.saturating_duration_since(base).as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    fn set(&self, fp: u64) -> usize {
        let sets = self.slots.len() / WAYS;
        usize::try_from(fp % sets.max(1) as u64).unwrap_or(0) * WAYS
    }

    /// Remembers `fp`. A *strong* entry (the sender paid for it with a
    /// long or fragmented ClientHello1) takes an empty or expired slot,
    /// else the oldest weak one, else the oldest; a *weak* one takes an
    /// empty, expired or weak slot only, so that cheap hellos cannot push
    /// strong entries out.
    fn insert(&mut self, fp: u64, now: Instant, strong: bool) {
        if self.slots.is_empty() {
            return;
        }
        let t = self.stamp(now);
        let lifetime = self.lifetime_ms;
        let at = self.set(fp);
        let Some(set) = self.slots.get_mut(at..at + WAYS) else {
            return;
        };
        let time = |s: &(u64, u64)| s.1 & !STRONG;
        let is_strong = |s: &(u64, u64)| s.1 & STRONG != 0;
        let free = |s: &(u64, u64)| s.1 == 0 || t.saturating_sub(time(s)) >= lifetime;
        let slot = match set.iter().position(|s| s.1 != 0 && s.0 == fp) {
            // the same address again: a weak entry does not weaken it
            Some(i) => Some(i),
            None => set.iter().position(free).or_else(|| {
                let oldest = |weak_only: bool| {
                    set.iter()
                        .enumerate()
                        .filter(|(_, s)| !weak_only || !is_strong(s))
                        .min_by_key(|(_, s)| time(s))
                        .map(|(i, _)| i)
                };
                if strong {
                    oldest(true).or_else(|| oldest(false))
                } else {
                    oldest(true)
                }
            }),
        };
        if let Some(s) = slot.and_then(|i| set.get_mut(i)) {
            let keep = s.0 == fp && is_strong(s);
            *s = (fp, t | if strong || keep { STRONG } else { 0 });
        }
    }

    fn contains(&mut self, fp: u64, now: Instant) -> bool {
        if self.slots.is_empty() || self.base.is_none() {
            return false;
        }
        let t = self.stamp(now);
        let at = self.set(fp);
        let lifetime = self.lifetime_ms;
        self.slots.get(at..at + WAYS).is_some_and(|set| {
            set.iter()
                .any(|s| s.1 != 0 && s.0 == fp && t.saturating_sub(s.1 & !STRONG) < lifetime)
        })
    }
}

// ------------------------------------------------------------------ entries

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    /// The pool's keyed 64-bit hash of the address (two addresses with the
    /// same hash, which a sender cannot aim at, share their limits).
    addr: u64,
    message_seq: u16,
    /// The claimed length.
    length: u32,
}

/// Which part of the pool a hello is charged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shelf {
    General = 0,
    /// [`PoolTuning::reserved_bytes`].
    Reserve = 1,
}

/// A fragment of a streamed hello: where it is, the keyed hash of its
/// bytes, and what it brought.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Range {
    /// Within a hello of at most `MAX_CLIENT_HELLO_LEN` (16 KiB) bytes.
    offset: u16,
    len: u16,
    /// 32 bits of the keyed hash: a forger who cannot see the key matches
    /// a range's bytes by chance once in 2^32 tries.
    hash: u32,
}

/// A fragment past the bytes taken, held.
#[derive(Clone, Copy, Debug, Default)]
struct Held {
    range: Range,
    /// Where its bytes are in [`HeldState::bytes`].
    at: u32,
    record_seq: u64,
    datagram_len: u32,
}

/// Fragments held past a gap (on first use).
#[derive(Debug)]
struct HeldState {
    /// [`PoolTuning::max_out_of_order_bytes`], allocated whole.
    bytes: Vec<u8>,
    frags: [Held; MAX_HELD],
    n: u8,
}

impl HeldState {
    fn bytes_held(&self) -> usize {
        self.frags[..usize::from(self.n)]
            .iter()
            .map(|h| h.range.len as usize)
            .sum()
    }
}

/// What an ACK needs (with [`PoolTuning::ack_requests`]).
#[derive(Debug, Default)]
struct AckState {
    /// The record numbers that brought bytes in order.
    records: [u64; MAX_ACKED],
    n: u8,
    /// Where the hello was when the last ACK was sent.
    acked_at: Option<usize>,
    /// The bytes of the ACKs sent, and the record number of the last.
    sent: usize,
    seq: Option<u64>,
}

/// The most ranges a streamed hello remembers to check (a hello of 8 KiB
/// in 1200-byte datagrams has 7).
const MAX_RANGES: usize = 8;

#[derive(Debug)]
struct Streamed {
    parser: StreamHello,
    /// The fragments taken in order, to check a later fragment of the same
    /// range against (first writer wins only while they agree).
    ranges: [Range; MAX_RANGES],
    n_ranges: u8,
    held: Option<Box<HeldState>>,
    ack: Option<Box<AckState>>,
    /// Whether the cookie's bytes are charged.
    cookie_charged: bool,
}

impl Streamed {
    fn new(setup: &StreamSetup, len: u32, ack: bool) -> Self {
        Self {
            parser: StreamHello::new(setup, len),
            ranges: [Range::default(); MAX_RANGES],
            n_ranges: 0,
            held: None,
            ack: ack.then(Box::default),
            cookie_charged: false,
        }
    }

    fn held_bytes(&self) -> usize {
        self.held.as_ref().map_or(0, |h| h.bytes_held())
    }

    /// The bytes charged besides [`stream_charge`].
    fn extra(&self, allowance: usize) -> usize {
        let held = if self.held.is_some() {
            HELD_CHARGE + allowance
        } else {
            0
        };
        let cookie = if self.cookie_charged {
            COOKIE_CHARGE
        } else {
            0
        };
        held + cookie
    }

    fn note_range(&mut self, r: Range) {
        if let Some(slot) = self.ranges.get_mut(usize::from(self.n_ranges)) {
            *slot = r;
            self.n_ranges += 1;
        }
    }

    /// Remembers a record that brought bytes in order (for an ACK).
    fn note_record(&mut self, record_seq: u64) {
        let Some(a) = self.ack.as_deref_mut() else {
            return;
        };
        let n = usize::from(a.n);
        if a.records[..n].contains(&record_seq) {
            return;
        }
        if let Some(slot) = a.records.get_mut(n) {
            *slot = record_seq;
            a.n += 1;
        }
    }
}

#[derive(Debug)]
enum Body {
    Buffered(Box<Reassembler>),
    Streamed(Box<Streamed>),
}

#[derive(Debug)]
struct Entry {
    key: Key,
    created: Instant,
    /// When it expires: the earlier of `created + lifetime` and the last
    /// progress plus `idle_timeout`.
    deadline: Instant,
    body: Body,
    shelf: Shelf,
    /// The bytes charged now.
    cost: usize,
    /// What it was charged when it came (a streamed hello's extras come
    /// on top).
    base: usize,
    /// Bytes of the datagrams that added to the hello: the anti-
    /// amplification budget of the reply (RFC 9147 §5.1).
    received: usize,
    /// The highest record sequence number that added to the hello.
    record_seq: u64,
    /// The score under which the hello is in its shelf's rank.
    ranked: u32,
}

impl Entry {
    fn length(&self) -> usize {
        self.key.length as usize
    }

    /// The bytes received (held out of order included) per byte charged.
    fn score(&self) -> u32 {
        let received = match &self.body {
            Body::Buffered(r) => r.received_bytes(),
            Body::Streamed(s) => s.parser.position() + s.held_bytes(),
        };
        score(received, self.cost)
    }
}

/// The eviction rank of a hello of which `received` bytes arrived and
/// that is charged `cost`: the bytes received per byte charged, in units
/// of 2^-20. What a sender pays (the bytes it sends) against what the pool
/// pays (the bytes it charges): a claim made of few bytes ranks low,
/// whatever its length, and to outrank a genuine hello a forger must send
/// about as much per byte charged as the client did.
fn score(received: usize, cost: usize) -> u32 {
    let r = received as u64;
    u32::try_from((r << 20) / (cost.max(1) as u64)).unwrap_or(u32::MAX)
}

#[derive(Debug, Default)]
struct AddressUse {
    /// Claimed bytes.
    bytes: usize,
    /// The ids of the address's hellos.
    hellos: Vec<u64>,
}

#[derive(Debug, Default)]
struct ShelfState {
    cap: usize,
    bytes: usize,
    /// Ids in creation order (ids grow).
    ids: BTreeSet<u64>,
    /// (score, newest first): the eviction order.
    rank: BTreeSet<(u32, Reverse<u64>)>,
}

/// A whole buffered ClientHello out of the pool.
#[derive(Debug)]
pub(crate) struct Completed {
    pub message: Message,
    /// The bytes of the datagrams that carried it.
    pub received: usize,
    /// The highest record sequence number among its records.
    pub record_seq: u64,
}

/// A whole streamed ClientHello out of the pool.
#[derive(Debug)]
pub(crate) struct StreamDone {
    pub hello: StreamedHello,
    /// The bytes of the datagrams that carried it.
    pub received: usize,
    /// The record sequence number for the reply: the highest among its
    /// records, and above any ACK sent for it.
    pub record_seq: u64,
    /// The bytes of the ACKs sent for it (they count against the reply's
    /// budget).
    pub sent: usize,
}

/// An ACK the pool asks the acceptor to send (RFC 9147 §7): the ClientHello
/// records taken so far, in a record numbered `seq`. Its bytes are already
/// counted against the hello's budget.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AckRequest {
    pub records: [u64; MAX_ACKED],
    pub n: usize,
    pub seq: u64,
}

impl AckRequest {
    /// The record: header, the list's length, 16 bytes per record number.
    pub(crate) fn len(&self) -> usize {
        13 + 2 + 16 * self.n
    }
}

/// What the pool did with a fragment.
#[derive(Debug)]
pub(crate) enum Pooled {
    /// Kept (or already had); the hello is not whole yet.
    Pending,
    /// Kept past a gap: the acceptor may send this ACK.
    Ack(AckRequest),
    /// A buffered hello is whole and left the pool.
    Complete(Completed),
    /// A streamed hello is whole and left the pool.
    Streamed(Box<StreamDone>),
    /// A streamed hello could not be a ClientHello and was dropped.
    Malformed,
    /// Not kept: over a limit or rejected by the reassembler.
    Refused,
}

/// The pool (see the module documentation).
#[derive(Debug)]
pub(crate) struct Pool {
    config: PoolConfig,
    r: Resolved,
    limits: ReassemblyLimits,
    /// Boxed: the map's spare capacity is then a pointer per slot.
    entries: HashMap<u64, Box<Entry>>,
    shelves: [ShelfState; 2],
    /// (deadline, id): the expiry order.
    deadlines: BTreeSet<(Instant, u64)>,
    /// By the keyed hash of the address.
    addresses: HashMap<u64, AddressUse>,
    cache: HrrCache,
    /// The key of the address hashes and of the ranges' hashes.
    hasher: RandomState,
    next_id: u64,
}

impl Pool {
    pub(crate) fn new(config: PoolConfig) -> Self {
        let r = config.resolve();
        let limits = reassembly_limits(r.max_hello_len.max(1));
        // the address table is part of the budget
        let table = r.hrr_cache_size.div_ceil(WAYS) * WAYS * CACHE_SLOT;
        let shelves = [
            ShelfState {
                cap: r
                    .max_bytes
                    .saturating_sub(r.reserved_bytes)
                    .saturating_sub(table),
                ..ShelfState::default()
            },
            ShelfState {
                cap: r.reserved_bytes,
                ..ShelfState::default()
            },
        ];
        let cache = HrrCache::new(r.hrr_cache_size, r.hrr_cache_lifetime);
        Self {
            config,
            r,
            limits,
            entries: HashMap::new(),
            shelves,
            deadlines: BTreeSet::new(),
            addresses: HashMap::new(),
            cache,
            hasher: RandomState::new(),
            next_id: 0,
        }
    }

    pub(crate) fn config(&self) -> &PoolConfig {
        &self.config
    }

    /// The bytes charged now.
    pub(crate) fn bytes(&self) -> usize {
        self.shelves.iter().map(|s| s.bytes).sum()
    }

    /// The bytes charged now to the reserve.
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.shelves[Shelf::Reserve as usize].bytes
    }

    /// The pending hellos.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The pending hellos that are streamed.
    pub(crate) fn streamed(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.body, Body::Streamed(_)))
            .count()
    }

    /// The pool's keyed hash of an address.
    fn addr(&self, peer: &ClientAddress) -> u64 {
        self.hasher.hash_one(peer)
    }

    /// Remembers that `peer` was sent a HelloRetryRequest: its next
    /// fragmented hello is buffered, in the reserve.
    /// `strong`: the sender paid for it (see [`HrrCache::insert`]).
    pub(crate) fn remember(&mut self, peer: &ClientAddress, now: Instant, strong: bool) {
        let fp = self.addr(peer);
        self.cache.insert(fp, now, strong);
    }

    /// Whether `peer` was sent a HelloRetryRequest within the cache's
    /// lifetime (as far as the cache remembers).
    pub(crate) fn recently_retried(&mut self, peer: &ClientAddress, now: Instant) -> bool {
        let fp = self.addr(peer);
        self.cache.contains(fp, now)
    }

    /// Drops the hellos past their deadline, and gives back the memory of
    /// the maps once they are mostly empty (after a flood).
    pub(crate) fn expire(&mut self, now: Instant) {
        while let Some(&(deadline, id)) = self.deadlines.first() {
            if deadline > now {
                break;
            }
            self.remove(id);
            self.deadlines.remove(&(deadline, id));
        }
        self.shrink();
    }

    /// Whether hello `id` is past the time a hello normally needs, so that
    /// it may be evicted whatever its score.
    fn is_stale(&self, id: u64, now: Instant) -> bool {
        let protect = self.r.stale_after.min(self.r.lifetime);
        self.entries
            .get(&id)
            .is_some_and(|e| now.saturating_duration_since(e.created) >= protect)
    }

    /// Takes one ClientHello fragment that is not a whole hello from
    /// `peer`. `datagram_len` is charged to the hello's reply budget if
    /// the fragment adds bytes (pass 0 for the later fragments of one
    /// datagram). `stream` is the acceptor's setup for streamed hellos;
    /// a new hello is streamed only if `may_stream` (it will get a
    /// HelloRetryRequest).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        record_seq: u64,
        frag: &HandshakeFragment<'_>,
        datagram_len: usize,
        stream: Option<&StreamSetup>,
        may_stream: bool,
    ) -> Pooled {
        self.expire(now);
        if self.r.max_bytes == 0 || frag.msg_type != HandshakeType::CLIENT_HELLO {
            return Pooled::Refused;
        }
        let length = frag.length as usize;
        // checked before anything is evicted for it
        let end = (frag.fragment_offset as usize).saturating_add(frag.fragment.len());
        if length == 0
            || length < self.r.min_hello_len
            || length > self.r.max_hello_len
            || end > length
            || frag.fragment.is_empty()
        {
            return Pooled::Refused;
        }
        let key = Key {
            addr: self.addr(peer),
            message_seq: frag.message_seq,
            length: frag.length,
        };
        let (id, created) = match self.find(&key) {
            Some(id) => (id, false),
            None => match self.create(now, key, frag, stream.filter(|_| may_stream)) {
                Some(id) => (id, true),
                None => return Pooled::Refused,
            },
        };
        let streamed = self
            .entries
            .get(&id)
            .is_some_and(|e| matches!(e.body, Body::Streamed(_)));
        if streamed {
            // (a streamed hello continues even through `accept` after
            // `accept_requiring_cookie`: it ends in a HelloRetryRequest)
            let Some(setup) = stream else {
                self.remove(id);
                return Pooled::Refused;
            };
            return self.push_streamed(now, id, record_seq, frag, datagram_len, setup);
        }
        self.push_buffered(now, id, created, record_seq, frag, datagram_len)
    }

    /// The pending hello of `key`: among its address's (a few), so that no
    /// map of its own is needed.
    fn find(&self, key: &Key) -> Option<u64> {
        self.addresses
            .get(&key.addr)?
            .hellos
            .iter()
            .copied()
            .find(|id| self.entries.get(id).is_some_and(|e| e.key == *key))
    }

    /// Makes room for and creates the pending hello of `key`; `None` if it
    /// does not deserve the room.
    fn create(
        &mut self,
        now: Instant,
        key: Key,
        frag: &HandshakeFragment<'_>,
        stream: Option<&StreamSetup>,
    ) -> Option<u64> {
        let cached = self.cache.contains(key.addr, now);
        let stream = stream.filter(|_| self.r.streaming && !cached);
        let id = self.next_id;
        let length = key.length as usize;
        let (body, cost, shelves) = match stream {
            Some(setup) => {
                // a streamed hello starts with its first bytes: a fragment
                // past them is held only once some are taken (a planted
                // fragment would otherwise wait for the client's head)
                if frag.fragment_offset != 0 {
                    return None;
                }
                let cost = stream_charge(setup, self.r.ack_requests);
                let incoming = score(frag.fragment.len(), cost);
                if !self.make_room(Shelf::General, key, cost, incoming, now) {
                    return None;
                }
                let s = Streamed::new(setup, key.length, self.r.ack_requests);
                (Body::Streamed(Box::new(s)), cost, Shelf::General)
            }
            None => {
                let cost = length.saturating_add(ENTRY_OVERHEAD);
                let incoming = score(frag.fragment.len(), cost);
                let shelf = if cached && self.shelves[Shelf::Reserve as usize].cap > 0 {
                    if self.make_room(Shelf::Reserve, key, cost, incoming, now) {
                        Shelf::Reserve
                    } else if self.make_room(Shelf::General, key, cost, incoming, now) {
                        Shelf::General
                    } else {
                        return None;
                    }
                } else if self.make_room(Shelf::General, key, cost, incoming, now) {
                    Shelf::General
                } else {
                    return None;
                };
                let r = Reassembler::starting_at(self.limits.clone(), frag.message_seq).ok()?;
                (Body::Buffered(Box::new(r)), cost, shelf)
            }
        };
        self.next_id = self.next_id.wrapping_add(1);
        let deadline = self.deadline(now, now);
        let entry = Entry {
            key,
            created: now,
            deadline,
            body,
            shelf: shelves,
            cost,
            base: cost,
            received: 0,
            record_seq: 0,
            ranked: 0,
        };
        let shelf = &mut self.shelves[shelves as usize];
        shelf.bytes = shelf.bytes.saturating_add(cost);
        shelf.ids.insert(id);
        shelf.rank.insert((0, Reverse(id)));
        let usage = self.addresses.entry(key.addr).or_default();
        usage.bytes = usage.bytes.saturating_add(length);
        usage.hellos.push(id);
        self.deadlines.insert((deadline, id));
        self.entries.insert(id, Box::new(entry));
        Some(id)
    }

    /// When a hello created at `created` and last added to at `progress`
    /// expires.
    fn deadline(&self, created: Instant, progress: Instant) -> Instant {
        let a = created.checked_add(self.r.lifetime).unwrap_or(created);
        let b = progress
            .checked_add(self.r.idle_timeout)
            .unwrap_or(progress);
        a.min(b)
    }

    /// The hello `id` changed at `now`: its deadline moves if it got new
    /// bytes, its charge (a streamed hello's extras) and score are brought
    /// up to date. `false` (and the hello dropped) if a larger charge does
    /// not fit its shelf.
    fn progressed(&mut self, id: u64, now: Instant, new_bytes: bool) -> bool {
        let allowance = self.r.max_out_of_order_bytes;
        let Some(entry) = self.entries.get(&id) else {
            return false;
        };
        let (old_deadline, old_cost, old_rank, shelf) =
            (entry.deadline, entry.cost, entry.ranked, entry.shelf);
        let deadline = if new_bytes {
            self.deadline(entry.created, now)
        } else {
            old_deadline
        };
        let cost = match &entry.body {
            Body::Streamed(s) => entry.base + s.extra(allowance),
            Body::Buffered(_) => old_cost,
        };
        let state = &self.shelves[shelf as usize];
        if cost > old_cost && state.bytes - old_cost + cost > state.cap {
            self.remove(id);
            return false;
        }
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        entry.cost = cost;
        entry.deadline = deadline;
        let rank = entry.score();
        entry.ranked = rank;
        if deadline != old_deadline {
            self.deadlines.remove(&(old_deadline, id));
            self.deadlines.insert((deadline, id));
        }
        let shelf = &mut self.shelves[shelf as usize];
        shelf.bytes = shelf.bytes - old_cost + cost;
        if rank != old_rank {
            shelf.rank.remove(&(old_rank, Reverse(id)));
            shelf.rank.insert((rank, Reverse(id)));
        }
        true
    }

    fn push_buffered(
        &mut self,
        now: Instant,
        id: u64,
        created: bool,
        record_seq: u64,
        frag: &HandshakeFragment<'_>,
        datagram_len: usize,
    ) -> Pooled {
        let Some(entry) = self.entries.get_mut(&id) else {
            return Pooled::Refused;
        };
        let Body::Buffered(reassembler) = &mut entry.body else {
            return Pooled::Refused;
        };
        let new_bytes = match reassembler.push(frag, Protection::Unprotected) {
            Ok(Push::Buffered { new_bytes, .. }) => {
                if new_bytes {
                    entry.received = entry.received.saturating_add(datagram_len);
                    entry.record_seq = entry.record_seq.max(record_seq);
                }
                new_bytes
            }
            Ok(_) | Err(_) => {
                if created {
                    self.remove(id);
                }
                return Pooled::Refused;
            }
        };
        let ready = reassembler.has_ready();
        if !ready {
            self.progressed(id, now, new_bytes);
            return Pooled::Pending;
        }
        let message = reassembler.pop();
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

    fn push_streamed(
        &mut self,
        now: Instant,
        id: u64,
        record_seq: u64,
        frag: &HandshakeFragment<'_>,
        datagram_len: usize,
        setup: &StreamSetup,
    ) -> Pooled {
        let allowance = self.r.max_out_of_order_bytes;
        // room for the held state is asked for before it is made
        let wants_held = self.entries.get(&id).is_some_and(|e| match &e.body {
            Body::Streamed(s) => {
                s.held.is_none()
                    && allowance > 0
                    && frag.fragment_offset as usize > s.parser.position()
                    && s.parser.position() > 0
            }
            Body::Buffered(_) => false,
        });
        let may_hold = wants_held && self.reserve_extra(id, HELD_CHARGE + allowance);
        let hasher = &self.hasher;
        let hash = |b: &[u8]| hasher.hash_one(b);
        let Some(entry) = self.entries.get_mut(&id) else {
            return Pooled::Refused;
        };
        let taken = take_streamed(
            entry,
            record_seq,
            frag,
            datagram_len,
            setup,
            allowance,
            may_hold || !wants_held,
            &hash,
        );
        let (new_bytes, ack) = match taken {
            Took::Bytes { new, ack } => (new, ack),
            Took::Conflict | Took::Malformed => {
                self.remove(id);
                return Pooled::Malformed;
            }
        };
        // a cookie appeared: its bytes are kept if they fit, else dropped
        // (the hello is then answered after its retransmission, without
        // the cookie being checked: a fragmented hello's address is
        // remembered anyway)
        let new_cookie = matches!(&entry.body, Body::Streamed(s)
            if s.parser.has_cookie() && !s.cookie_charged);
        if new_cookie {
            let fits = self.reserve_extra(id, COOKIE_CHARGE);
            if let Some(Body::Streamed(s)) = self.entries.get_mut(&id).map(|e| &mut e.body) {
                if fits {
                    s.cookie_charged = true;
                } else {
                    s.parser.forget_cookie();
                }
            }
        }
        let Some(entry) = self.entries.get_mut(&id) else {
            return Pooled::Refused;
        };
        let whole = match &entry.body {
            Body::Streamed(s) => s.parser.position() == s.parser.len(),
            Body::Buffered(_) => false,
        };
        if whole {
            let Some(Entry {
                body: Body::Streamed(s),
                received,
                record_seq,
                ..
            }) = self.remove(id)
            else {
                return Pooled::Refused;
            };
            let (sent, ack_seq) = s.ack.as_deref().map_or((0, None), |a| (a.sent, a.seq));
            let reply_seq = match ack_seq {
                Some(a) => record_seq.max(a.saturating_add(1)),
                None => record_seq,
            };
            return match s.parser.finish() {
                Ok(hello) => Pooled::Streamed(Box::new(StreamDone {
                    hello,
                    received,
                    record_seq: reply_seq,
                    sent,
                })),
                Err(_) => Pooled::Malformed,
            };
        }
        if !self.progressed(id, now, new_bytes) {
            return Pooled::Refused;
        }
        match ack {
            Some(a) => Pooled::Ack(a),
            None => Pooled::Pending,
        }
    }

    /// Whether `extra` more bytes for hello `id` fit its shelf (they are
    /// charged by [`progressed`](Self::progressed)).
    fn reserve_extra(&self, id: u64, extra: usize) -> bool {
        self.entries.get(&id).is_some_and(|e| {
            let state = &self.shelves[e.shelf as usize];
            state.bytes.saturating_add(extra) <= state.cap
        })
    }

    /// Evicts until a new hello `key` charged `cost`, whose first fragment
    /// scores `incoming`, fits in `shelf`; `false` (and nothing evicted for
    /// it) if it does not deserve the room. Hellos past
    /// [`PoolTuning::stale_after`] go first, the oldest first; then the
    /// hello with the lowest score, the newest among equal scores, but only
    /// if it scores below the incoming fragment: a tie keeps the hello
    /// already there. First within the address (any shelf), then in the
    /// shelf.
    fn make_room(
        &mut self,
        shelf: Shelf,
        key: Key,
        cost: usize,
        incoming: u32,
        now: Instant,
    ) -> bool {
        let length = key.length as usize;
        let cap = self.shelves[shelf as usize].cap;
        if cost > cap || length > self.r.max_bytes_per_address {
            return false;
        }
        // decide first, evict after: a refused hello evicts nothing
        let mut victims: Vec<u64> = Vec::new();
        if let Some(usage) = self.addresses.get(&key.addr) {
            let mut count = usage.hellos.len();
            let mut bytes = usage.bytes;
            let mut candidates: Vec<u64> = usage.hellos.clone();
            while count >= self.r.max_hellos_per_address
                || bytes.saturating_add(length) > self.r.max_bytes_per_address
            {
                let Some(victim) = self.pick(&candidates, incoming, now) else {
                    return false;
                };
                candidates.retain(|&c| c != victim);
                count = count.saturating_sub(1);
                bytes = bytes.saturating_sub(self.entries.get(&victim).map_or(0, |e| e.length()));
                victims.push(victim);
            }
        }
        let mut freed: usize = victims
            .iter()
            .filter_map(|v| self.entries.get(v))
            .filter(|e| e.shelf == shelf)
            .map(|e| e.cost)
            .sum();
        let state = &self.shelves[shelf as usize];
        let mut stale = state.ids.iter().copied();
        let mut ranked = state.rank.iter().map(|&(s, Reverse(id))| (s, id));
        while state.bytes.saturating_sub(freed).saturating_add(cost) > cap {
            // the oldest hellos past stale_after, then the lowest scores
            let next_stale = stale.by_ref().find(|id| !victims.contains(id));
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
            freed = freed.saturating_add(self.entries.get(&victim).map_or(0, |e| e.cost));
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

    fn remove(&mut self, id: u64) -> Option<Entry> {
        let entry = *self.entries.remove(&id)?;
        self.deadlines.remove(&(entry.deadline, id));
        let shelf = &mut self.shelves[entry.shelf as usize];
        shelf.ids.remove(&id);
        shelf.rank.remove(&(entry.ranked, Reverse(id)));
        shelf.bytes = shelf.bytes.saturating_sub(entry.cost);
        if let Some(usage) = self.addresses.get_mut(&entry.key.addr) {
            usage.bytes = usage.bytes.saturating_sub(entry.length());
            usage.hellos.retain(|&h| h != id);
            if usage.hellos.is_empty() {
                self.addresses.remove(&entry.key.addr);
            }
        }
        Some(entry)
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
        if spare(self.addresses.capacity(), self.addresses.len()) {
            self.addresses.shrink_to_fit();
        }
    }

    /// Checks the bookkeeping (tests).
    #[cfg(all(test, feature = "aws-lc-rs"))]
    fn check(&self) {
        for (i, shelf) in self.shelves.iter().enumerate() {
            let mine: Vec<(&u64, &Entry)> = self
                .entries
                .iter()
                .map(|(id, e)| (id, &**e))
                .filter(|(_, e)| e.shelf as usize == i)
                .collect();
            assert_eq!(mine.iter().map(|(_, e)| e.cost).sum::<usize>(), shelf.bytes);
            assert!(shelf.bytes <= shelf.cap, "{} > {}", shelf.bytes, shelf.cap);
            assert_eq!(shelf.ids.len(), mine.len());
            assert_eq!(shelf.rank.len(), mine.len());
            for (id, e) in mine {
                assert!(shelf.ids.contains(id));
                assert!(shelf.rank.contains(&(e.ranked, Reverse(*id))));
            }
        }
        assert!(self.bytes() <= self.r.max_bytes);
        assert_eq!(self.deadlines.len(), self.entries.len());
        for (id, e) in &self.entries {
            assert_eq!(self.find(&e.key), Some(*id));
            assert_eq!(e.ranked, e.score());
            assert!(self.deadlines.contains(&(e.deadline, *id)));
            match &e.body {
                Body::Buffered(r) => assert!(r.buffered_bytes() <= e.length()),
                Body::Streamed(s) => {
                    assert!(s.held_bytes() <= self.r.max_out_of_order_bytes);
                    if let Some(h) = &s.held {
                        assert!(h.bytes.capacity() <= self.r.max_out_of_order_bytes);
                    }
                    assert_eq!(e.cost, e.base + s.extra(self.r.max_out_of_order_bytes));
                }
            }
        }
        for (peer, usage) in &self.addresses {
            let mine: Vec<&Entry> = self
                .entries
                .values()
                .map(|e| &**e)
                .filter(|e| e.key.addr == *peer)
                .collect();
            assert_eq!(mine.len(), usage.hellos.len());
            assert!(usage.hellos.len() <= self.r.max_hellos_per_address);
            assert_eq!(mine.iter().map(|e| e.length()).sum::<usize>(), usage.bytes);
            assert!(usage.bytes <= self.r.max_bytes_per_address);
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

/// What [`take_streamed`] did.
enum Took {
    /// Kept: whether new bytes were taken or held, and the ACK to send.
    Bytes { new: bool, ack: Option<AckRequest> },
    /// The bytes cannot start a ClientHello.
    Malformed,
    /// A fragment of a range already taken, with other bytes: one of the
    /// two was forged (or the client restarted), and which is not known;
    /// the hello is dropped, the client's retransmission rebuilds it.
    Conflict,
}

/// Takes a fragment into a streamed hello.
///
/// - At offset 0, and not the first fragment taken: a new start (the
///   client's retransmission after a forged head, or a forged head after
///   the client's): the hello starts again from it, so that the client's
///   own head always wins in the end (last writer wins for heads).
/// - A fragment of a range taken: compared (keyed hashes); other bytes
///   drop the hello ([`Took::Conflict`]).
/// - In order: into the parser, with the held fragments that start where
///   it ends.
/// - Past a gap, once bytes are taken: held if `may_hold` and it fits,
///   else dropped (the client's retransmission brings it again); a held
///   fragment of the same offset is replaced.
#[allow(clippy::too_many_arguments)]
fn take_streamed(
    entry: &mut Entry,
    record_seq: u64,
    frag: &HandshakeFragment<'_>,
    datagram_len: usize,
    setup: &StreamSetup,
    allowance: usize,
    may_hold: bool,
    hash: &dyn Fn(&[u8]) -> u64,
) -> Took {
    let Body::Streamed(s) = &mut entry.body else {
        return Took::Malformed;
    };
    let off = frag.fragment_offset as usize;
    let end = off + frag.fragment.len();
    // (the pool takes hellos of at most MAX_CLIENT_HELLO_LEN, 16 KiB)
    let range = Range {
        offset: off as u16,
        len: frag.fragment.len() as u16,
        hash: hash(frag.fragment) as u32,
    };
    let same = |r: &Range| r.offset == range.offset && r.len == range.len;
    if let Some(t) = s.ranges[..usize::from(s.n_ranges)].iter().find(|r| same(r)) {
        if t.hash == range.hash {
            // a duplicate
            return Took::Bytes {
                new: false,
                ack: None,
            };
        }
        if off != 0 {
            return Took::Conflict;
        }
    }
    if off == 0 && s.parser.position() > 0 {
        // a new start: the hello starts again from it (the ACK state keeps
        // what was sent)
        let ack = s.ack.take();
        **s = Streamed::new(setup, s.parser.len() as u32, ack.is_some());
        if let Some(mut a) = ack {
            a.n = 0;
            a.acked_at = None;
            s.ack = Some(a);
        }
        entry.received = 0;
        entry.record_seq = 0;
    }
    let pos = s.parser.position();
    if end <= pos {
        // within bytes taken, but not a range seen: nothing to check it
        // against, nothing new
        return Took::Bytes {
            new: false,
            ack: None,
        };
    }
    if off < pos {
        // overlaps bytes taken in a range not seen: its overlap cannot be
        // checked, so it is not taken (a forger would otherwise need no
        // boundary). A client whose path MTU changed resends from a new
        // head, which starts the hello again
        return Took::Bytes {
            new: false,
            ack: None,
        };
    }
    if off == pos {
        if s.parser.feed(setup, frag.fragment).is_err() {
            return Took::Malformed;
        }
        entry.received = entry.received.saturating_add(datagram_len);
        entry.record_seq = entry.record_seq.max(record_seq);
        s.note_range(range);
        s.note_record(record_seq);
        // the held fragments that start where the bytes taken end (one
        // that overlaps them cannot be checked: dropped)
        while let Some(h) = s.held.as_deref_mut() {
            let pos = s.parser.position();
            let n = usize::from(h.n);
            h.frags[..n].sort_by_key(|f| f.range.offset);
            let Some(i) = h.frags[..n]
                .iter()
                .position(|f| f.range.offset as usize <= pos)
            else {
                break;
            };
            let f = h.frags[i];
            h.frags.copy_within(i + 1..n, i);
            h.n -= 1;
            if f.range.offset as usize != pos {
                continue;
            }
            let at = f.at as usize;
            let bytes = h
                .bytes
                .get(at..at + f.range.len as usize)
                .unwrap_or(&[])
                .to_vec();
            if h.n == 0 {
                h.bytes.clear();
            }
            if s.parser.feed(setup, &bytes).is_err() {
                return Took::Malformed;
            }
            entry.received = entry.received.saturating_add(f.datagram_len as usize);
            entry.record_seq = entry.record_seq.max(f.record_seq);
            s.note_range(f.range);
            s.note_record(f.record_seq);
        }
        return Took::Bytes {
            new: true,
            ack: None,
        };
    }
    if pos == 0 {
        // nothing taken yet: nothing is held (see `create`)
        return Took::Bytes {
            new: false,
            ack: None,
        };
    }
    // past a gap
    let mut new = false;
    if may_hold && allowance > 0 {
        let h = s.held.get_or_insert_with(|| {
            Box::new(HeldState {
                bytes: Vec::with_capacity(allowance),
                frags: [Held::default(); MAX_HELD],
                n: 0,
            })
        });
        let n = usize::from(h.n);
        // a fragment of the same offset replaces the one held (last
        // writer wins until it is taken)
        if let Some(i) = h.frags[..n]
            .iter()
            .position(|f| f.range.offset == range.offset)
        {
            h.frags.copy_within(i + 1..n, i);
            h.n -= 1;
            if h.n == 0 {
                h.bytes.clear();
            }
        }
        let n = usize::from(h.n);
        if n < MAX_HELD && h.bytes.len() + frag.fragment.len() <= allowance {
            let at = h.bytes.len() as u32;
            h.bytes.extend_from_slice(frag.fragment);
            h.frags[n] = Held {
                range,
                at,
                record_seq,
                datagram_len: u32::try_from(datagram_len).unwrap_or(u32::MAX),
            };
            h.n += 1;
            new = true;
        }
    }
    // RFC 9147 §7.1: an ACK on a gap, of what was taken in order, once
    // per position
    let mut ack = None;
    if let Some(a) = s.ack.as_deref_mut()
        && a.n > 0
        && a.acked_at != Some(pos)
    {
        let n = usize::from(a.n);
        let mut req = AckRequest {
            records: [0; MAX_ACKED],
            n,
            seq: record_seq,
        };
        req.records[..n].copy_from_slice(&a.records[..n]);
        // within the bytes the hello's datagrams brought (RFC 9147 §5.1
        // allows three times; the HelloRetryRequest needs the rest)
        if a.sent + req.len() <= entry.received {
            a.sent += req.len();
            a.seq = Some(a.seq.map_or(record_seq, |q| q.max(record_seq)));
            a.acked_at = Some(pos);
            ack = Some(req);
        }
    }
    Took::Bytes { new, ack }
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

// the tests use the aws-lc-rs provider
#[cfg(all(test, feature = "aws-lc-rs"))]
// the fields are set one by one, as a user outside the crate must
#[allow(clippy::field_reassign_with_default)]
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

    fn setup() -> StreamSetup {
        StreamSetup::new(&*crate::crypto::aws_lc_rs::provider(), None).unwrap()
    }

    #[test]
    fn the_settings_are_checked_and_derived() {
        assert!(reassembly_limits(8192).validate().is_ok());
        let d = PoolConfig::default();
        assert!(d.validate().is_ok());
        assert_eq!(d.effective_reserved_bytes(), DEFAULT_POOL_BYTES / 4);
        assert_eq!(d.effective_hrr_cache_size(), 4096);
        assert_eq!(d.effective_max_lifetime(), 4 * DEFAULT_POOL_LIFETIME);
        // only the budget changed: the rest follows
        let mut small = PoolConfig::default();
        small.max_bytes = 64 * 1024;
        assert!(small.validate().is_ok());
        assert_eq!(small.effective_reserved_bytes(), 16 * 1024);
        assert_eq!(small.effective_hrr_cache_size(), 128);
        // too small for a reserve: none
        small.max_bytes = 32 * 1024;
        assert_eq!(small.effective_reserved_bytes(), 0);
        assert!(small.validate().is_ok());
        let mut off = PoolConfig::default();
        off.max_bytes = 0;
        assert!(off.validate().is_ok());
        assert_eq!(off.effective_hrr_cache_size(), 0);
        let bad: Vec<PoolConfig> = vec![
            {
                let mut c = PoolConfig::default();
                c.tuning.max_hello_len = 0;
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.max_hellos_per_address = 0;
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.max_bytes_per_address = 100;
                c
            },
            {
                let mut c = PoolConfig::default();
                c.max_bytes = 100;
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.reserved_bytes = Some(c.max_bytes);
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.reserved_bytes = Some(100);
                c
            },
            {
                let mut c = PoolConfig::default();
                c.lifetime = Duration::ZERO;
                c
            },
            {
                let mut c = PoolConfig::default();
                c.lifetime = Duration::from_secs(61);
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.max_lifetime = Some(Duration::from_secs(61));
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.max_out_of_order_bytes = 9000;
                c
            },
            {
                let mut c = PoolConfig::default();
                c.tuning.hrr_cache_lifetime = Duration::from_secs(301);
                c
            },
        ];
        for c in bad {
            assert!(c.validate().is_err(), "{c:?}");
        }
    }

    #[test]
    fn the_cache_remembers_within_its_lifetime() {
        let fp = |i: u16| u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut c = HrrCache::new(16, Duration::from_secs(30));
        let t = Instant::now();
        assert!(!c.contains(fp(0), t));
        c.insert(fp(0), t, true);
        assert!(c.contains(fp(0), t + Duration::from_secs(29)));
        assert!(!c.contains(fp(0), t + Duration::from_secs(30)));
        assert!(!c.contains(fp(1), t));
        // full: the oldest of a set goes first, and the table never grows
        for i in 1..1000 {
            c.insert(fp(i), t + Duration::from_millis(u64::from(i)), true);
        }
        assert_eq!(c.slots.len(), 16);
        assert!(c.contains(fp(999), t + Duration::from_secs(1)));
        let mut none = HrrCache::new(0, Duration::from_secs(30));
        none.insert(fp(0), t, true);
        assert!(!none.contains(fp(0), t));
    }

    #[test]
    fn buffered_and_streamed_hellos_keep_the_books() {
        let setup = setup();
        let mut config = PoolConfig::default();
        config.max_bytes = 64 * 1024;
        config.tuning.min_hello_len = 1;
        let mut p = Pool::new(config);
        let now = Instant::now();
        let body: Vec<u8> = (0..100u8).collect();
        // buffered: any order
        assert!(matches!(
            p.push(
                now,
                &peer(0),
                7,
                &frag(0, 100, 50, &body[50..]),
                80,
                None,
                false
            ),
            Pooled::Pending
        ));
        p.check();
        assert_eq!(p.bytes(), 100 + ENTRY_OVERHEAD);
        let Pooled::Complete(c) = p.push(
            now,
            &peer(0),
            8,
            &frag(0, 100, 0, &body[..50]),
            70,
            None,
            false,
        ) else {
            panic!()
        };
        assert_eq!(c.message.body, body);
        assert_eq!(c.received, 150);
        assert_eq!(p.len(), 0);
        p.check();
        // streamed: junk is refused at once
        assert!(matches!(
            p.push(
                now,
                &peer(1),
                0,
                &frag(0, 100, 0, &[0xff; 50]),
                70,
                Some(&setup),
                true
            ),
            Pooled::Malformed
        ));
        assert_eq!(p.len(), 0);
        // a remembered address is buffered even where streaming is allowed,
        // in the reserve
        p.remember(&peer(2), now, true);
        assert!(matches!(
            p.push(
                now,
                &peer(2),
                0,
                &frag(0, 100, 0, &[0xff; 50]),
                70,
                Some(&setup),
                true
            ),
            Pooled::Pending
        ));
        assert_eq!(p.reserved_bytes(), 100 + ENTRY_OVERHEAD);
        p.check();
        p.expire(now + p.r.lifetime);
        assert_eq!(p.len(), 0);
        assert_eq!(p.bytes(), 0);
        p.check();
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
        let setup = setup();
        let mut config = PoolConfig::default();
        config.max_bytes = 12 * (300 + ENTRY_OVERHEAD);
        config.lifetime = Duration::from_millis(300);
        config.tuning.reserved_bytes = Some(4 * (300 + ENTRY_OVERHEAD));
        config.tuning.max_bytes_per_address = 500;
        config.tuning.max_hellos_per_address = 2;
        config.tuning.max_hello_len = 300;
        config.tuning.min_hello_len = 1;
        config.tuning.ack_requests = true;
        let mut p = Pool::new(config);
        let mut now = Instant::now();
        // a valid start, then anything
        let mut data = vec![0xfe, 0xfd];
        data.extend_from_slice(&[7; 32]);
        data.extend_from_slice(&[0, 0, 0, 2, 0x13, 0x01, 1, 0, 0]);
        data.resize(300, 0);
        for _ in 0..20_000 {
            let r = next();
            now += Duration::from_millis(r % 7);
            let len = (r >> 8) as usize % 320 + 1;
            let off = (r >> 20) as usize % (len + 10);
            let n = (r >> 32) as usize % 200;
            let end = (off + n).min(data.len());
            let bytes = data.get(off..end).unwrap_or(&[]);
            let who = peer((r >> 40) as u16 % 8);
            if r % 97 == 0 {
                p.remember(&who, now, r % 2 == 0);
            }
            let stream = r >> 63 == 1;
            let _ = p.push(
                now,
                &who,
                r >> 48,
                &frag((r >> 56) as u16 % 3, len as u32, off as u32, bytes),
                n,
                Some(&setup),
                stream,
            );
            p.check();
        }
    }

    #[test]
    fn weak_entries_do_not_push_strong_ones_out() {
        let fp = |i: u64| i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut c = HrrCache::new(64, Duration::from_secs(30));
        let t = Instant::now();
        for i in 0..64 {
            c.insert(fp(i), t, true);
        }
        // a flood of weak entries: every strong one stays
        for i in 1000..100_000 {
            c.insert(fp(i), t + Duration::from_millis(1), false);
        }
        let kept = (0..64).filter(|&i| c.contains(fp(i), t)).count();
        assert_eq!(kept, 64);
        // strong ones push the oldest out
        for i in 200..264 {
            c.insert(fp(i), t + Duration::from_millis(2), true);
        }
        assert!((200..264).filter(|&i| c.contains(fp(i), t)).count() > 30);
        // and expired slots are free for weak ones
        let later = t + Duration::from_secs(31);
        c.insert(fp(5000), later, false);
        assert!(c.contains(fp(5000), later));
    }

    #[test]
    fn a_cookie_without_room_is_dropped_not_the_hello() {
        use crate::codec::{
            CipherSuite, ClientHello, Encode, Extension, Extensions, KeyShareEntry, List,
            NamedGroup, ProtocolVersion, SignatureScheme,
        };
        let setup = StreamSetup::new(
            &*crate::crypto::aws_lc_rs::provider(),
            Some(vec![(
                CipherSuite::TLS_AES_128_GCM_SHA256,
                crate::crypto::HashAlgorithm::Sha256,
            )]),
        )
        .unwrap();
        let groups = [NamedGroup::X25519];
        let x = [9u8; 32];
        let shares = [KeyShareEntry {
            group: NamedGroup::X25519,
            key_exchange: &x,
        }];
        let versions = [ProtocolVersion::DTLS1_3];
        let schemes = [SignatureScheme::ECDSA_SECP256R1_SHA256];
        let cookie = [3u8; 80];
        let ext = [
            Extension::SupportedVersions(List::from_items(&versions)),
            Extension::SupportedGroups(List::from_items(&groups)),
            Extension::SignatureAlgorithms(List::from_items(&schemes)),
            Extension::Cookie(&cookie),
            Extension::KeyShareClient(List::from_items(&shares)),
        ];
        let suites = [CipherSuite::TLS_AES_128_GCM_SHA256];
        let body = ClientHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random: [1; 32],
            legacy_session_id: &[],
            cookie: &[],
            cipher_suites: List::from_items(&suites),
            compression_methods: &[0],
            extensions: Some(Extensions::new(&ext)),
        }
        .encode_to_vec()
        .unwrap();
        // room for one streamed hello and not for its cookie
        let base = stream_charge(&setup, false);
        let mut config = PoolConfig::default();
        config.tuning.max_hello_len = 300;
        config.tuning.min_hello_len = 1;
        config.tuning.reserved_bytes = Some(0);
        config.tuning.hrr_cache_size = Some(4);
        config.max_bytes = 300 + ENTRY_OVERHEAD + 4 * CACHE_SLOT;
        assert!(config.validate().is_ok());
        assert!(base <= 300 + ENTRY_OVERHEAD && base + COOKIE_CHARGE > 300 + ENTRY_OVERHEAD);
        let mut p = Pool::new(config);
        let now = Instant::now();
        let len = body.len() as u32;
        assert!(matches!(
            p.push(
                now,
                &peer(0),
                0,
                &frag(0, len, 0, &body[..60]),
                80,
                Some(&setup),
                true
            ),
            Pooled::Pending
        ));
        p.check();
        let Pooled::Streamed(done) = p.push(
            now,
            &peer(0),
            1,
            &frag(0, len, 60, &body[60..]),
            200,
            Some(&setup),
            true,
        ) else {
            panic!()
        };
        assert!(done.hello.cookie_unverified);
        assert!(done.hello.cookie.is_none());
        assert_eq!(p.bytes(), 0);
    }
}
