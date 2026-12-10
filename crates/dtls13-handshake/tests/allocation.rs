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
