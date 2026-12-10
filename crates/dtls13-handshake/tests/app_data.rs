//! Application data records are bounded by the protocol, not by the MTU
//! (docs/DESIGN.md §4.2): up to the peer's record_size_limit (RFC 8449 §4),
//! else 2^14 bytes of data (RFC 8446 §5.1, RFC 5246 §6.2.1), in DTLS 1.3
//! and DTLS 1.2. The MTU still governs the handshake flights. A record is
//! sealed straight into the caller's buffer, so the connection's memory
//! does not grow with the records it sends.

mod common;

use std::sync::Arc;

use common::*;
use dtls13_handshake::{DEFAULT_MTU, Error, MAX_RECORD_LEN, ServerConfig};

const MAX_DATA: usize = 1 << 14;

/// What a DTLS 1.3 server sends a client that announced no
/// record_size_limit: one byte less (OpenSSL refuses a DTLS 1.3 record
/// with the full 2^14; docs/DESIGN.md §9.5).
const MAX_DATA_13: usize = MAX_DATA - 1;

/// The IPv4 minimum (RFC 791): a full record is 28 times as long.
const SMALL_MTU: usize = 576;

/// DTLS 1.3 record overhead with the default options: the unified header
/// with a 16-bit sequence number and a length (5), the content type (1),
/// the tag (16).
const OVERHEAD_13: usize = 5 + 1 + 16;

/// Sizes around the MTU, up to the limit.
fn sizes(max: usize, overhead: usize) -> Vec<usize> {
    let at_mtu = DEFAULT_MTU - overhead;
    let mut v = vec![
        0,
        1,
        at_mtu - 1,
        at_mtu,
        at_mtu + 1,
        DEFAULT_MTU,
        8000,
        max - 1,
        max,
    ];
    v.retain(|&n| n <= max);
    v
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

fn config(limit: Option<u16>) -> Arc<ServerConfig> {
    let mut b = server_builder("server-p256");
    if let Some(l) = limit {
        b = b.with_record_size_limit(l);
    }
    Arc::new(b.build().unwrap())
}

/// Sends each size from the server, checks the client gets it intact, and
/// that one byte more is refused.
fn server_sends<C: PeerClient>(p: &mut Pair<C>, max: usize, overhead: usize) {
    let now = p.now;
    let mtu = p.conn().mtu();
    let memory = p.conn().memory_usage();
    let mut out = vec![0u8; MAX_RECORD_LEN];
    for n in sizes(max, overhead) {
        let d = data(n);
        let len = p.conn().send(now, &d, &mut out).unwrap();
        assert_eq!(len, n + overhead, "{n}");
        assert!(len <= MAX_RECORD_LEN);
        let before = p.client.received().len();
        p.client.handle_datagram(now, &mut out[..len]);
        assert_eq!(p.client.received().len(), before + 1, "{n}");
        assert_eq!(p.client.received().last().unwrap(), &d, "{n}");
    }
    assert_eq!(
        p.conn().send(now, &data(max + 1), &mut out),
        Err(Error::PayloadTooLarge { max })
    );
    // the MTU and the connection's memory did not change
    assert_eq!(p.conn().mtu(), mtu);
    assert_eq!(p.conn().memory_usage(), memory);
    assert!(!p.conn().is_closed());
}

/// `out` too small for the record: BufferTooSmall with the length needed,
/// and nothing consumed (the next record follows without a gap).
fn short_buffer<C: PeerClient>(p: &mut Pair<C>, overhead: usize) {
    let now = p.now;
    let d = data(4000);
    let mut out = vec![0u8; 4000 + overhead - 1];
    assert_eq!(
        p.conn().send(now, &d, &mut out),
        Err(Error::BufferTooSmall {
            needed: 4000 + overhead
        })
    );
    let sent = p.conn().stats().datagrams_sent;
    let mut out = vec![0u8; 4000 + overhead];
    let n = p.conn().send(now, &d, &mut out).unwrap();
    assert_eq!(p.conn().stats().datagrams_sent, sent + 1);
    p.client.handle_datagram(now, &mut out[..n]);
    assert_eq!(p.client.received().last().unwrap(), &d);
}

/// The client sends records of each size; the server opens them.
fn client_sends<C: PeerClient>(p: &mut Pair<C>, max: usize) {
    let mut out = vec![0u8; MAX_RECORD_LEN + 64];
    for n in sizes(max, 0) {
        let d = data(n);
        let len = p.client.send(&d, &mut out).unwrap();
        p.server_received.clear();
        p.deliver(out[..len].to_vec());
        assert_eq!(p.server_received, vec![d], "{n}");
    }
}

#[test]
fn dtls13_records_up_to_2_14() {
    // without a record_size_limit from the client: 2^14 - 1 bytes from
    // the server, 2^14 from the client
    let mut p = connected(server_config(), ClientConfig::new());
    assert_eq!(p.conn().mtu(), DEFAULT_MTU);
    server_sends(&mut p, MAX_DATA_13, OVERHEAD_13);
    short_buffer(&mut p, OVERHEAD_13);
    client_sends(&mut p, MAX_DATA);
}

#[test]
fn dtls13_records_with_a_small_mtu() {
    // a small MTU still lets a full record through: the MTU only
    // shapes the handshake flights
    let config = Arc::new(
        server_builder("server-p256")
            .with_mtu(SMALL_MTU)
            .build()
            .unwrap(),
    );
    let mut c = ClientConfig::new();
    c.mtu = SMALL_MTU;
    let mut p = connected(config, c);
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let now = p.now;
    let d = data(MAX_DATA_13);
    let n = p.conn().send(now, &d, &mut out).unwrap();
    assert_eq!(n, MAX_DATA_13 + OVERHEAD_13);
    p.client.handle_datagram(now, &mut out[..n]);
    assert_eq!(p.client.received.last().unwrap(), &d);
}

#[test]
fn dtls13_full_records_for_a_client_that_announces_them() {
    // a client that announces a record_size_limit of 2^14 + 1 gets the
    // full 2^14 bytes; one without gets 2^14 - 1
    let mut c = ClientConfig::new();
    c.record_size_limit = Some(16385);
    let mut p = connected(server_config(), c);
    server_sends(&mut p, MAX_DATA, OVERHEAD_13);
    let mut p = connected(server_config(), ClientConfig::new());
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let now = p.now;
    assert_eq!(
        p.conn().send(now, &data(MAX_DATA), &mut out),
        Err(Error::PayloadTooLarge { max: MAX_DATA_13 })
    );
    // what the server accepts is not changed: full records from the client
    client_sends(&mut p, MAX_DATA);
}

#[test]
fn dtls13_peer_record_size_limit() {
    // RFC 8449 §4: the client's limit, smaller or larger than the MTU,
    // bounds the records (it includes the content type byte in DTLS 1.3)
    for limit in [256u16, 1000, 1300, 4000, 16385] {
        let mut c = ClientConfig::new();
        c.record_size_limit = Some(limit);
        let mut p = connected(config(None), c);
        let max = usize::from(limit) - 1;
        server_sends(&mut p, max, OVERHEAD_13);
    }
}

#[test]
fn dtls13_our_record_size_limit_bounds_what_we_accept() {
    // the server advertises 2^14 + 1 by default, so full records from the
    // client are accepted; a smaller configured limit is announced and
    // the client keeps to it
    let mut c = ClientConfig::new();
    c.record_size_limit = Some(16385);
    let mut p = connected(config(None), c);
    assert_eq!(p.client.peer_record_size_limit, Some(16385));
    client_sends(&mut p, MAX_DATA);

    let mut c = ClientConfig::new();
    c.record_size_limit = Some(16385);
    let mut p = connected(config(Some(2000)), c);
    assert_eq!(p.client.peer_record_size_limit, Some(2000));
    client_sends(&mut p, 1999);
}

#[test]
fn our_record_size_limit_is_announced_within_the_protocol_maximum() {
    // RFC 8449 §4: "Endpoints MUST NOT send a value higher than the
    // protocol-defined maximum record size unless explicitly allowed by
    // such a future version or extension" (2^14 + 1 in TLS 1.3); a larger
    // configured value is announced as that maximum, and full records
    // still go both ways
    for configured in [16386u16, 30000, u16::MAX] {
        let mut c = ClientConfig::new();
        c.record_size_limit = Some(16385);
        let mut p = connected(config(Some(configured)), c);
        assert_eq!(p.client.peer_record_size_limit, Some(16385), "{configured}");
        client_sends(&mut p, MAX_DATA);
        server_sends(&mut p, MAX_DATA, OVERHEAD_13);
    }
}

#[test]
fn handshake_flights_stay_within_the_mtu() {
    // the server's flights are still cut to the MTU
    let mut p = Pair::new(server_config(), ClientConfig::new());
    for _ in 0..4 {
        for d in p.client_output() {
            p.deliver(d);
        }
        for mut d in p.server_output() {
            assert!(d.len() <= DEFAULT_MTU, "{}", d.len());
            p.client.handle_datagram(p.now, &mut d);
        }
    }
    assert!(p.complete());
}

#[cfg(feature = "dtls12")]
mod dtls12 {
    use super::*;

    /// DTLS 1.2 AEAD record overhead: the header (13), the explicit nonce
    /// of AES-GCM (8), the tag (16).
    const OVERHEAD_12_GCM: usize = 13 + 8 + 16;

    #[test]
    fn dtls12_records_up_to_2_14() {
        let mut p = connected12(server_config(), Client12Config::new());
        server_sends(&mut p, MAX_DATA, OVERHEAD_12_GCM);
        short_buffer(&mut p, OVERHEAD_12_GCM);
        client_sends(&mut p, MAX_DATA);
    }

    #[test]
    fn dtls12_peer_record_size_limit() {
        // RFC 8449 §4: in TLS 1.2 the limit covers the plaintext alone
        for limit in [64u16, 100, 1300, 4000, 16384] {
            let mut c = Client12Config::new();
            c.record_size_limit = Some(limit);
            let mut p = connected12(config(None), c);
            server_sends(&mut p, usize::from(limit), OVERHEAD_12_GCM);
        }
    }

    #[test]
    fn dtls12_records_with_a_small_mtu() {
        let config = Arc::new(
            server_builder("server-p256")
                .with_mtu(SMALL_MTU)
                .build()
                .unwrap(),
        );
        let mut c = Client12Config::new();
        c.mtu = SMALL_MTU;
        let mut p = connected12(config, c);
        let mut out = vec![0u8; MAX_RECORD_LEN];
        let now = p.now;
        let d = data(MAX_DATA);
        let n = p.conn().send(now, &d, &mut out).unwrap();
        assert_eq!(n, MAX_DATA + OVERHEAD_12_GCM);
        p.client.handle_datagram(now, &mut out[..n]);
        assert_eq!(p.client.received.last().unwrap(), &d);
    }
}

#[test]
fn full_records_need_no_larger_mtu() {
    // the workaround this replaces, raising the MTU to 2^14 + 256 after the
    // handshake, grew the connection's scratch buffer to that size; sending
    // full records now leaves the connection's memory as it was
    let mut p = connected(server_config(), ClientConfig::new());
    let now = p.now;
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let steady = p.conn().memory_usage();
    p.conn().send(now, &data(MAX_DATA_13), &mut out).unwrap();
    assert_eq!(p.conn().memory_usage(), steady);
    p.conn().set_mtu(MAX_RECORD_LEN);
    let raised = p.conn().memory_usage();
    assert!(raised >= steady + MAX_RECORD_LEN - DEFAULT_MTU);
    eprintln!(
        "DTLS 1.3 connection: {steady} bytes; with the MTU raised to {MAX_RECORD_LEN}: {raised}"
    );
}

#[cfg(feature = "dtls12")]
#[test]
fn dtls12_full_records_need_no_larger_mtu() {
    let mut p = connected12(server_config(), Client12Config::new());
    let now = p.now;
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let steady = p.conn().memory_usage();
    p.conn().send(now, &data(MAX_DATA), &mut out).unwrap();
    assert_eq!(p.conn().memory_usage(), steady);
    p.conn().set_mtu(MAX_RECORD_LEN);
    let raised = p.conn().memory_usage();
    assert!(raised >= steady + MAX_RECORD_LEN - DEFAULT_MTU);
    eprintln!(
        "DTLS 1.2 connection: {steady} bytes; with the MTU raised to {MAX_RECORD_LEN}: {raised}"
    );
}
