//! The acceptor allocates nothing on the Rust heap before a valid cookie
//! (docs/DESIGN.md §4.1, §9.1: "no allocation before a valid cookie (test
//! with a counting allocator: the Reply path does not allocate)"). The
//! count is per thread, so other tests of this binary do not disturb it.
//! (The allocator is the one `unsafe` item, in this test binary only; the
//! crate itself forbids unsafe code.)

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Instant;

use common::*;
use dtls13_cookie::ClientAddress;
use dtls13_handshake::{Accept, DropReason};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|c| c.set(c.get() + 1));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCATIONS.with(Cell::get);
    let r = f();
    (ALLOCATIONS.with(Cell::get) - before, r)
}

#[test]
fn the_reply_and_drop_paths_do_not_allocate() {
    assert!(allocations(|| vec![0u8; 10]).0 >= 1, "the counter counts");
    let mut a = acceptor(server_config());
    let peer = client_address();
    let mut out = vec![0u8; 4096];
    let now = Instant::now();
    let (_, ch1) = client_hello1(ClientConfig::new());
    // warm up anything lazy in the provider
    let _ = a.accept(now, &peer, &ch1, &mut out);

    // ClientHello1 -> HelloRetryRequest
    let (n, r) = allocations(|| a.accept(now, &peer, &ch1, &mut out));
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(n, 0, "HelloRetryRequest");

    // a HelloRetryRequest that asks for a key share
    let mut cfg = ClientConfig::new();
    cfg.key_shares = vec![dtls13_codec::NamedGroup::SECP256R1];
    let (_, ch1b) = client_hello1(cfg);
    let (n, r) = allocations(|| a.accept(now, &peer, &ch1b, &mut out));
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(n, 0, "HelloRetryRequest with a group");

    // ClientHello2 from another address -> illegal_parameter
    let mut c = TestClient::new(provider(), ClientConfig::new());
    let mut d = vec![0u8; 4096];
    let len = c.poll_transmit(now, &mut d).unwrap();
    let Accept::Reply(m) = a.accept(now, &peer, &d[..len], &mut out) else {
        panic!()
    };
    c.handle_datagram(now, &mut out[..m].to_vec());
    let len = c.poll_transmit(now, &mut d).unwrap();
    let ch2 = d[..len].to_vec();
    let other = addr(5);
    let (n, r) = allocations(|| a.accept(now, &other, &ch2, &mut out));
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(
        plain_alert(
            &out[..match r {
                Accept::Reply(n) => n,
                _ => 0,
            }]
        ),
        Some(dtls13_codec::AlertDescription::ILLEGAL_PARAMETER)
    );
    assert_eq!(n, 0, "illegal_parameter for a bad cookie");

    // drops
    for junk in [
        &b""[..],
        &[0x16, 0xfe, 0xfd][..],
        &[0x2e, 0, 0, 0, 4, 1, 2, 3, 4][..],
    ] {
        let (n, r) = allocations(|| a.accept(now, &peer, junk, &mut out));
        assert!(matches!(r, Accept::Drop(DropReason::NotClientHello)));
        assert_eq!(n, 0, "drop");
    }

    // the valid ClientHello2 allocates: that is where the connection starts
    let (n, r) = allocations(|| a.accept(now, &peer, &ch2, &mut out));
    assert!(matches!(r, Accept::New { .. }));
    assert!(n > 0);
}

#[cfg(feature = "dtls12")]
#[test]
fn the_hello_verify_request_does_not_allocate() {
    // DTLS 1.2 (RFC 6347 §4.2.1): the HelloVerifyRequest for a hello without
    // a cookie, and a new one for an invalid cookie, allocate nothing
    let mut a = acceptor(server_config());
    let peer = client_address();
    let mut out = vec![0u8; 4096];
    let now = Instant::now();
    let mut c = TestClient12::new(provider(), Client12Config::new());
    let mut d = vec![0u8; 4096];
    let len = c.poll_transmit(now, &mut d).unwrap();
    let ch1 = d[..len].to_vec();
    let _ = a.accept(now, &peer, &ch1, &mut out);
    let (n, r) = allocations(|| a.accept(now, &peer, &ch1, &mut out));
    let Accept::Reply(m) = r else { panic!("{r:?}") };
    assert_eq!(
        plain_handshake(&out[..m]).unwrap().2,
        dtls13_codec::HandshakeType::HELLO_VERIFY_REQUEST
    );
    assert_eq!(n, 0, "HelloVerifyRequest");
    c.handle_datagram(now, &mut out[..m].to_vec());
    let len = c.poll_transmit(now, &mut d).unwrap();
    let ch2 = d[..len].to_vec();
    // ClientHello2 from another address: a new HelloVerifyRequest
    let other = addr(5);
    let (n, r) = allocations(|| a.accept(now, &other, &ch2, &mut out));
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(n, 0, "HelloVerifyRequest for an invalid cookie");
    // the valid ClientHello2 allocates: the connection
    let (n, r) = allocations(|| a.accept(now, &peer, &ch2, &mut out));
    assert!(matches!(r, Accept::New { .. }));
    assert!(n > 0);
}

/// Sends `sizes` from the server and the client of a connected pair and
/// checks that neither the server's `send` nor its `handle_datagram`
/// allocates, and that the connection's memory stays the same
/// (docs/DESIGN.md §4.2: application data is sealed straight into the
/// caller's buffer, whatever its size).
fn application_data_does_not_allocate<C: PeerClient>(p: &mut Pair<C>) {
    let now = p.now;
    let mut out = vec![0u8; dtls13_handshake::MAX_RECORD_LEN];
    let mut from_client = vec![0u8; dtls13_handshake::MAX_RECORD_LEN];
    // warm up anything lazy in the provider
    let _ = p.conn().send(now, &[1; 100], &mut out);
    let memory = p.conn().memory_usage();
    let mtu = p.conn().mtu();
    // (2^14 - 1: the most a DTLS 1.3 client without record_size_limit gets)
    for n in [0, 100, mtu, 8000, (1 << 14) - 1] {
        let data = vec![7u8; n];
        let (a, r) = allocations(|| p.conn().send(now, &data, &mut out));
        assert!(r.is_ok(), "{n}: {r:?}");
        assert_eq!(a, 0, "send of {n} bytes");
        let len = p.client.send(&data, &mut from_client).unwrap();
        let conn = p.conn.as_mut().unwrap();
        let (a, got) = allocations(|| {
            conn.handle_datagram(now, &mut from_client[..len])
                .map(<[u8]>::len)
                .sum::<usize>()
        });
        assert_eq!(got, n);
        assert_eq!(a, 0, "receiving {n} bytes");
        assert_eq!(p.conn().memory_usage(), memory, "{n}");
    }
}

#[test]
fn application_data_of_any_size_does_not_allocate() {
    let mut p = connected(server_config(), ClientConfig::new());
    application_data_does_not_allocate(&mut p);
}

#[cfg(feature = "dtls12")]
#[test]
fn dtls12_application_data_of_any_size_does_not_allocate() {
    let mut p = connected12(server_config(), Client12Config::new());
    application_data_does_not_allocate(&mut p);
}

#[test]
fn validate_allocates_as_accept_does() {
    // Acceptor::validate takes accept's paths: two acceptors fed the same
    // datagrams, one through accept and one through validate, allocate
    // the same on every answer but the new connection (nothing for the
    // HelloRetryRequest and the drops); the valid ClientHello2 allocates
    // a ValidatedHello instead (the box, the ClientHello, the
    // HelloRetryRequest), and building it the connection
    let mut a = acceptor(server_config());
    let mut b = acceptor(server_config());
    let peer = client_address();
    let (mut x, mut y) = (vec![0u8; 4096], vec![0u8; 4096]);
    let now = Instant::now();
    let (_, ch1) = client_hello1(ClientConfig::new());
    let _ = a.accept(now, &peer, &ch1, &mut x);
    let _ = b.validate(now, &peer, &ch1, &mut y);
    let mut both = |from: &ClientAddress, d: &[u8], what: &str| {
        let (n, r) = allocations(|| a.accept(now, from, d, &mut x));
        let (m, s) = allocations(|| b.validate(now, from, d, &mut y));
        assert_eq!(n, m, "{what}: {r:?} / {s:?}");
        (n, r, s)
    };
    let (n, r, _) = both(&peer, &ch1, "HelloRetryRequest");
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(n, 0, "HelloRetryRequest");
    for junk in [&b""[..], &[0x16, 0xfe, 0xfd][..]] {
        let (n, r, _) = both(&peer, junk, "drop");
        assert!(matches!(r, Accept::Drop(DropReason::NotClientHello)));
        assert_eq!(n, 0, "drop");
    }
    let mut c = TestClient::new(provider(), ClientConfig::new());
    let mut d = vec![0u8; 4096];
    let len = c.poll_transmit(now, &mut d).unwrap();
    let mut out = vec![0u8; 4096];
    let Accept::Reply(m) = acceptor(server_config()).accept(now, &peer, &d[..len], &mut out) else {
        panic!()
    };
    c.handle_datagram(now, &mut out[..m].to_vec());
    let len = c.poll_transmit(now, &mut d).unwrap();
    let ch2 = d[..len].to_vec();
    let (_, r, _) = both(&addr(5), &ch2, "illegal_parameter for a bad cookie");
    assert!(matches!(r, Accept::Reply(_)));
    let (n, r) = allocations(|| b.validate(now, &peer, &ch2, &mut y));
    let Accept::Validated(v) = r else {
        panic!("{r:?}")
    };
    assert!(n > 0 && n <= 4, "{n}");
    let (n, r) = allocations(|| v.build(now, &mut y));
    assert!(matches!(r, Accept::New { .. }));
    assert!(n > 0);
}
