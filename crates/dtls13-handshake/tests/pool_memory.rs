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
/// `datagrams`, and returns (hellos, bytes charged, live heap growth,
/// live heap growth after the hellos expired).
fn fill(datagrams: impl Fn() -> Vec<Vec<u8>>) -> (usize, usize, isize, isize) {
    // hellos of any length: the shortest ones cost the most bookkeeping
    // per byte charged (DEFAULT_POOL_MIN_HELLO_LEN refuses them by default)
    let mut pool = dtls13_handshake::PoolConfig::default();
    pool.min_hello_len = 1;
    let mut a = acceptor(server_config()).with_pool_config(pool).unwrap();
    let now = Instant::now();
    let mut out = vec![0u8; 4096];
    let ds = datagrams();
    let base = LIVE.load(Ordering::SeqCst);
    for i in 0..5000u32 {
        for d in &ds {
            let r = a.accept(now, &spoofed(i), d, &mut out);
            assert!(!matches!(r, Accept::Reply(_) | Accept::New { .. }));
        }
    }
    let live = LIVE.load(Ordering::SeqCst) - base;
    let (hellos, charged) = (a.pending_hellos(), a.pending_bytes());
    a.expire_pending(now + a.pool_config().lifetime);
    assert_eq!(a.pending_hellos(), 0);
    let after = LIVE.load(Ordering::SeqCst) - base;
    (hellos, charged, live, after)
}

#[test]
fn the_heap_stays_within_the_charge() {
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
