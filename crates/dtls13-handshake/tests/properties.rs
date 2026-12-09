//! Property tests: arbitrary datagrams never panic the acceptor or a
//! connection, the acceptor's replies stay within three times the
//! datagram (RFC 9147 §5.1) and never make a connection without a cookie,
//! and a connection's memory stays bounded (docs/DESIGN.md §5.4).

mod common;

use std::time::Instant;

use common::*;
use dtls13_handshake::Accept;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_datagrams_into_the_acceptor(d in proptest::collection::vec(any::<u8>(), 0..1500)) {
        let mut a = acceptor(server_config());
        let mut out = vec![0u8; 4096];
        match a.accept(Instant::now(), &client_address(), &d, &mut out) {
            Accept::Reply(n) => prop_assert!(n <= 3 * d.len()),
            Accept::New { .. } => prop_assert!(false, "a connection from arbitrary bytes"),
            _ => {}
        }
    }

    #[test]
    fn changed_client_hellos_into_the_acceptor(
        at in any::<prop::sample::Index>(),
        mask in 1u8..,
        second in any::<bool>(),
    ) {
        let mut a = acceptor(server_config());
        let (mut c, ch1) = client_hello1(ClientConfig::new());
        let mut out = vec![0u8; 4096];
        let mut d = ch1;
        if second {
            let Accept::Reply(n) = a.accept(Instant::now(), &client_address(), &d, &mut out) else {
                return Err(TestCaseError::fail("no HelloRetryRequest"));
            };
            c.handle_datagram(Instant::now(), &mut out[..n].to_vec());
            let mut buf = vec![0u8; 4096];
            let n = c.poll_transmit(Instant::now(), &mut buf).unwrap();
            d = buf[..n].to_vec();
        }
        let i = at.index(d.len());
        d[i] ^= mask;
        match a.accept(Instant::now(), &client_address(), &d, &mut out) {
            Accept::Reply(n) => prop_assert!(n <= 3 * d.len()),
            // only a ClientHello2 whose change missed everything the cookie
            // binds (for example a GREASE-free unknown field) may connect
            Accept::New { .. } => prop_assert!(second),
            _ => {}
        }
    }

    #[test]
    fn arbitrary_datagrams_into_a_connection(
        ds in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 1..20),
    ) {
        let mut p = Pair::new(server_config(), ClientConfig::new());
        let fin = p.until_final_flight();
        for d in ds {
            p.deliver(d);
            prop_assert!(p.conn().memory_usage() < 64 * 1024);
        }
        // arbitrary bytes are never authentic: the handshake still completes
        for d in fin {
            p.deliver(d);
        }
        prop_assert!(p.complete());
    }
}
