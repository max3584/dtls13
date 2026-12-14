//! Checking a cookie allocates nothing on the Rust heap (docs/DESIGN.md
//! §4.1: the acceptor allocates nothing per client before the cookie round
//! trip; §9.1: "no allocation before a valid cookie"). Minting does not
//! either. The count is per thread, so the other tests of this binary do
//! not disturb it. (The allocator is the one `unsafe` item, in this test
//! binary only; the crate itself forbids unsafe code.)

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use common::*;
use dtls13::cookie::ClientHelloParams;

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
fn verifying_and_minting_do_not_allocate() {
    // the counter counts
    assert!(allocations(|| vec![0u8; 10]).0 >= 1);
    let keys = keys();
    let c13 = mint13(&keys, T0, &client(), &state());
    let c12 = mint12(&keys, T0, &client(), &hello());
    let mut bad = c13.clone();
    bad[20] ^= 1;
    // warm up anything lazy in the provider
    let _ = keys.verify_dtls13(T0, &client(), &c13);

    let (n, r) = allocations(|| keys.verify_dtls13(T0, &client(), &c13));
    assert!(r.is_ok());
    assert_eq!(n, 0, "verify_dtls13");
    let (n, r) = allocations(|| keys.verify_dtls13(T0, &client(), &bad));
    assert!(r.is_err());
    assert_eq!(n, 0, "verify_dtls13, bad tag");
    let (n, r) = allocations(|| keys.verify_dtls12(T0, &client(), &hello(), &c12));
    assert!(r.is_ok());
    assert_eq!(n, 0, "verify_dtls12");
    let (n, r) = allocations(|| keys.verify_dtls12(T0, &client(), &hello(), &[]));
    assert!(r.is_err());
    assert_eq!(n, 0, "verify_dtls12, no cookie");

    // a ClientHello with 120 cipher suites still fits the stack buffer
    let suites: Vec<u8> = (0..240u8).collect();
    let h = ClientHelloParams {
        session_id: &[7; 32],
        cipher_suites: &suites,
        ..hello()
    };
    let c = mint12(&keys, T0, &client(), &h);
    let (n, r) = allocations(|| keys.verify_dtls12(T0, &client(), &h, &c));
    assert!(r.is_ok());
    assert_eq!(n, 0, "verify_dtls12, 120 suites");

    // scheduled keys with a refreshed cache do not allocate either
    let sched = dtls13::cookie::CookieKeys::with_schedule(
        provider(),
        dtls13::cookie::CookieConfig::default(),
        &secret(4),
        T0,
    )
    .unwrap();
    let c = mint13(&sched, T0, &client(), &state());
    let (n, r) = allocations(|| sched.verify_dtls13(T0.saturating_add_secs(1), &client(), &c));
    assert!(r.is_ok());
    assert_eq!(n, 0, "verify_dtls13, scheduled");

    let mut out = [0u8; 200];
    let (n, r) = allocations(|| keys.mint_dtls13(T0, &client(), &state(), &mut out));
    assert!(r.is_ok());
    assert_eq!(n, 0, "mint_dtls13");
    let (n, r) = allocations(|| keys.mint_dtls12(T0, &client(), &hello(), &mut out));
    assert!(r.is_ok());
    assert_eq!(n, 0, "mint_dtls12");
}
