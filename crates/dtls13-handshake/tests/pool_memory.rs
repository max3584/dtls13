//! The pending ClientHello pool's real heap use against what it is
//! charged (docs/DESIGN.md §5.4, §7.2): a counting allocator measures
//! the live heap while the pool is full of the costliest hellos, and
//! after they expire.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Instant;

use common::*;
use dtls13_codec::{ContentType, HandshakeFragment, HandshakeType};
use dtls13_handshake::Accept;

struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);

// SAFETY: forwards to the system allocator and only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, Ordering::SeqCst);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::SeqCst);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::SeqCst);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The counters are the whole process's: the tests that read them run
/// one at a time, or one would count the other's allocations.
static MEASURING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn measuring() -> std::sync::MutexGuard<'static, ()> {
    MEASURING.lock().unwrap_or_else(|e| e.into_inner())
}

fn spoofed(i: u32) -> dtls13_cookie::ClientAddress {
    dtls13_cookie::ClientAddress::from(std::net::SocketAddr::from((
        [10, (i >> 16) as u8, (i >> 8) as u8, i as u8],
        1000,
    )))
}

/// One record with these ClientHello fragments: (length, offset, bytes).
fn record(seq: u64, list: &[(usize, usize, &[u8])]) -> Vec<u8> {
    let mut hs = Vec::new();
    for &(length, offset, bytes) in list {
        let f = HandshakeFragment {
            msg_type: HandshakeType::CLIENT_HELLO,
            length: length as u32,
            message_seq: 0,
            fragment_offset: offset as u32,
            fragment: bytes,
        };
        hs.extend(dtls13_codec::Encode::encode_to_vec(&f).unwrap());
    }
    let mut out = vec![0u8; hs.len() + 13];
    let n = client::plaintext(ContentType::HANDSHAKE, seq, &hs, &mut out);
    out.truncate(n);
    out
}

/// Fills a fresh acceptor's pool from many addresses with hellos made by
/// `datagrams`, and returns (hellos, bytes charged, live heap growth (the
/// larger of the counting allocator's and glibc's, which counts each
/// allocation's overhead), live heap growth after the hellos expired).
fn fill(datagrams: impl Fn() -> Vec<Vec<u8>>) -> (usize, usize, isize, isize) {
    // hellos of any length: the shortest ones cost the most bookkeeping
    // per byte charged (DEFAULT_POOL_MIN_HELLO_LEN refuses them by default)
    let mut pool = dtls13_handshake::PoolConfig::default();
    pool.tuning.min_hello_len = 1;
    // buffered whole (the streamed: a_streamed_hello_stays_within_its_charge)
    pool.streaming = false;
    let mut a = acceptor(server_config()).with_pool_config(pool).unwrap();
    let now = Instant::now();
    let mut out = vec![0u8; 4096];
    let ds = datagrams();
    let base = LIVE.load(Ordering::SeqCst);
    let cbase = glibc::in_use();
    for i in 0..5000u32 {
        for d in &ds {
            let r = a.accept(now, &spoofed(i), d, &mut out);
            assert!(!matches!(r, Accept::Reply(_) | Accept::New { .. }));
        }
    }
    let live = (LIVE.load(Ordering::SeqCst) - base).max(glibc::in_use() - cbase);
    let (hellos, charged) = (a.pending_hellos(), a.pending_bytes());
    a.expire_pending(now + a.pool_config().effective_max_lifetime());
    assert_eq!(a.pending_hellos(), 0);
    let after = LIVE.load(Ordering::SeqCst) - base;
    (hellos, charged, live, after)
}

#[test]
fn the_heap_stays_within_the_charge() {
    let _one_at_a_time = measuring();
    type Datagrams = Box<dyn Fn() -> Vec<Vec<u8>>>;
    let cases: Vec<(&str, Datagrams)> = vec![
        // 32 one-byte ranges of a 64-byte hello: the most bookkeeping for
        // the least claimed length (the pool's charge is per hello)
        (
            "ranges",
            Box::new(|| {
                let b = [7u8];
                (0..4)
                    .map(|k| {
                        let list: Vec<(usize, usize, &[u8])> =
                            (0..8).map(|j| (64, 2 * (k * 8 + j), &b[..])).collect();
                        record(k as u64, &list)
                    })
                    .collect()
            }),
        ),
        // the smallest hellos: two bytes, one received
        ("tiny", Box::new(|| vec![record(0, &[(2, 0, &[1])])])),
        // the largest: 8 KiB claimed, one byte received
        ("large", Box::new(|| vec![record(0, &[(8192, 0, &[1])])])),
    ];
    for (name, make) in cases {
        let (hellos, charged, live, after) = fill(make);
        eprintln!(
            "{name}: {hellos} hellos, {charged} bytes charged, {live} live, {after} after expiry"
        );
        assert!(hellos > 0, "{name}");
        // the documented bound: the live heap within what is charged
        assert!(
            live <= charged as isize,
            "{name}: {live} live for {charged} charged"
        );
        // after a flood the maps give their memory back
        assert!(after <= 16 * 1024, "{name}: {after} kept after expiry");
    }
}

/// glibc's heap statistics: everything malloc holds, the C allocations of
/// the provider (aws-lc's hash states) included, which the counting
/// allocator does not see.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod glibc {
    #[repr(C)]
    struct Mallinfo2 {
        arena: usize,
        ordblks: usize,
        smblks: usize,
        hblks: usize,
        hblkhd: usize,
        usmblks: usize,
        fsmblks: usize,
        uordblks: usize,
        fordblks: usize,
        keepcost: usize,
    }

    unsafe extern "C" {
        fn mallinfo2() -> Mallinfo2;
    }

    /// The bytes in use in malloc's heap (with each chunk's overhead).
    pub fn in_use() -> isize {
        // SAFETY: mallinfo2 takes nothing and returns a plain struct.
        let m = unsafe { mallinfo2() };
        (m.uordblks + m.hblkhd) as isize
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod glibc {
    pub fn in_use() -> isize {
        0
    }
}

/// A ClientHello1 body of `len` bytes that decodes (padded).
fn valid_body(len: usize) -> Vec<u8> {
    let mut c = ClientConfig::new();
    c.mtu = 16000;
    c.extra_extensions = vec![(21, Vec::new())];
    let base = client_hello1(c.clone()).1.len() - 25;
    c.extra_extensions = vec![(21, vec![0; len - base])];
    let (_, d) = client_hello1(c);
    let (_, _, _, body) = plain_handshake(&d).unwrap();
    assert_eq!(body.len(), len);
    body
}

#[test]
fn a_streamed_hello_stays_within_its_charge() {
    let _one_at_a_time = measuring();
    // streamed hellos (PoolConfig::streaming, the default): the whole heap
    // (Rust and the provider's C allocations, glibc's statistics) while
    // the pool is full of them, against what they are charged. The
    // costliest: stopped before the client's suites (both hashes, each
    // twice), and with a ChooseConfig (the names kept for it)
    let body = valid_body(2000);
    let cases: [(&str, bool, usize); 4] = [
        ("fixed, suites read", true, 600),
        ("fixed, before the suites", true, 20),
        ("chooser, before the suites", false, 20),
        ("chooser, suites read", false, 600),
    ];
    let mut results = Vec::new();
    // budgets that leave the maps at every fill (their spare capacity
    // is the part that varies)
    let budgets = [1u32, 2, 3, 4, 5, 6, 7, 8].map(|k| k as usize * 1024 * 1024 / 4 + 2 * 20_000);
    for ((name, fixed, n), budget) in cases
        .iter()
        .flat_map(|c| budgets.iter().map(move |b| (*c, *b)))
    {
        let mut pool = dtls13_handshake::PoolConfig::default();
        pool.max_bytes = budget;
        let a = if fixed {
            acceptor(server_config())
        } else {
            dtls13_handshake::Acceptor::new(
                std::sync::Arc::new(server_config()),
                dtls13_handshake::CookiePolicy::Always(cookie_keys()),
            )
        };
        let mut a = a.with_pool_config(pool).unwrap();
        let now = Instant::now();
        let mut out = vec![0u8; 4096];
        let d = record(0, &[(2000, 0, &body[..n])]);
        // one first, so that the maps' first allocations are not counted
        // against a few hellos
        let _ = a.accept(now, &spoofed(999_999), &d, &mut out);
        let (base, cbase) = (LIVE.load(Ordering::SeqCst), glibc::in_use());
        let mut i = 0;
        loop {
            let before = a.pending_hellos();
            let r = a.accept(now, &spoofed(i), &d, &mut out);
            assert!(matches!(r, Accept::Pending | Accept::Drop(_)), "{r:?}");
            i += 1;
            if a.pending_hellos() == before {
                break;
            }
        }
        let live = LIVE.load(Ordering::SeqCst) - base;
        let heap = glibc::in_use() - cbase;
        let (hellos, charged) = (a.pending_hellos(), a.pending_bytes());
        eprintln!(
            "{name}, {budget}: {hellos} hellos, {} bytes charged each, {} bytes of Rust heap and {} \
             of malloc's each",
            charged / hellos,
            live / hellos as isize,
            heap / hellos as isize,
        );
        results.push((name, hellos, live, heap, charged));
        drop(a);
    }
    for (name, hellos, live, heap, charged) in results {
        assert!(hellos > 30, "{name}");
        assert!(
            live <= charged as isize,
            "{name}: {live} live for {charged}"
        );
        assert!(
            heap <= charged as isize,
            "{name}: {heap} heap for {charged}"
        );
    }
}
