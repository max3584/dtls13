//! Fragmented ClientHellos and the acceptor's pending ClientHello pool
//! (docs/DESIGN.md §7.2, §5.4), with X25519MLKEM768 (RFC 10024): a hybrid
//! ClientHello is about 1.4 KB and comes in several fragments on a path
//! with a 1200-byte MTU (RFC 9147 §5.5). Also the HelloRetryRequest that
//! asks for the hybrid group or away from it (§7.3), the checks on the
//! hybrid share, and the routing of a retransmitted fragment.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use dtls13_codec::{
    AlertDescription, ContentType, Decode, Extension, HandshakeFragment, HandshakeType, NamedGroup,
    ServerHello,
};
use dtls13_handshake::{
    Accept, Acceptor, CookiePolicy, DropReason, ENTRY_OVERHEAD, PoolConfig, Route,
};

/// A client like OpenSSL 4.1's default: X25519MLKEM768 first with a share,
/// and an X25519 share.
fn hybrid_client() -> ClientConfig {
    let mut c = ClientConfig::new();
    c.groups = vec![
        NamedGroup::X25519_MLKEM768,
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ];
    c.key_shares = vec![NamedGroup::X25519_MLKEM768, NamedGroup::X25519];
    c
}

/// The default configuration with the groups of the `mlkem` feature's
/// `DEFAULT_GROUPS` (so the tests do not depend on the feature).
fn server_config() -> Arc<dtls13_handshake::ServerConfig> {
    Arc::new(
        server_builder("server-p256")
            .with_groups(&[
                NamedGroup::X25519_MLKEM768,
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
            ])
            .build()
            .unwrap(),
    )
}

/// The pool of M10: every hello buffered whole, 1 MiB, no reserve, 10 s
/// from the first fragment. The tests of the buffered pool use it (it is
/// still what `CookiePolicy::WhenNeeded` and ClientHello2s get).
fn buffered_pool() -> PoolConfig {
    let mut c = PoolConfig::default();
    c.max_bytes = 1024 * 1024;
    c.streaming = false;
    c.lifetime = Duration::from_secs(10);
    c.tuning.max_lifetime = Some(Duration::from_secs(10));
    c.tuning.reserved_bytes = Some(0);
    c.tuning.hrr_cache_size = Some(0);
    c
}

fn buffered_acceptor(config: Arc<dtls13_handshake::ServerConfig>) -> Acceptor {
    acceptor(config).with_pool_config(buffered_pool()).unwrap()
}

fn buffered_pair() -> Pair {
    Pair::with_acceptor(buffered_acceptor(server_config()), hybrid_client())
}

/// The datagrams of the client's next flight.
fn flight(c: &mut TestClient, now: Instant) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut out = vec![0u8; 16384];
    while let Some(n) = c.poll_transmit(now, &mut out) {
        v.push(out[..n].to_vec());
    }
    v
}

fn accept(a: &mut Acceptor, now: Instant, d: &[u8]) -> (Accept, Vec<u8>) {
    let mut out = vec![0u8; 4096];
    let r = a.accept(now, &client_address(), d, &mut out);
    if let Accept::Reply(n) = r {
        out.truncate(n);
    }
    (r, out)
}

/// The group a HelloRetryRequest asks for.
fn hrr_group(reply: &[u8]) -> Option<NamedGroup> {
    let (_, _, t, body) = plain_handshake(reply).unwrap();
    assert_eq!(t, HandshakeType::SERVER_HELLO);
    let sh = ServerHello::decode_exact(&body).unwrap();
    assert!(sh.is_hello_retry_request());
    sh.extensions().iter().find_map(|e| match e {
        Extension::KeyShareHelloRetryRequest(g) => Some(g),
        _ => None,
    })
}

/// A ClientHello body cut into fragments at `cuts`, one record each.
fn fragments(seq: u64, message_seq: u16, body: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    let mut points = vec![0];
    points.extend(cuts.iter().copied().filter(|&c| c > 0 && c < body.len()));
    points.push(body.len());
    points.sort_unstable();
    points.dedup();
    points
        .windows(2)
        .enumerate()
        .map(|(i, w)| {
            fragment(
                seq + i as u64,
                message_seq,
                body.len(),
                w[0],
                &body[w[0]..w[1]],
            )
        })
        .collect()
}

fn fragment(seq: u64, message_seq: u16, length: usize, offset: usize, bytes: &[u8]) -> Vec<u8> {
    let f = HandshakeFragment {
        msg_type: HandshakeType::CLIENT_HELLO,
        length: length as u32,
        message_seq,
        fragment_offset: offset as u32,
        fragment: bytes,
    };
    let f = dtls13_codec::Encode::encode_to_vec(&f).unwrap();
    let mut out = vec![0u8; f.len() + 13];
    let n = client::plaintext(ContentType::HANDSHAKE, seq, &f, &mut out);
    out.truncate(n);
    out
}

/// The whole ClientHello1 body of a client (sent unfragmented).
fn hello_body(mut config: ClientConfig) -> Vec<u8> {
    config.mtu = 16000;
    let (_, d) = client_hello1(config);
    let (_, _, _, body) = plain_handshake(&d).unwrap();
    body
}

#[test]
fn a_fragmented_hybrid_hello_completes() {
    // RFC 9147 §5.5: a ClientHello may be fragmented; the server must
    // reassemble it before the cookie can be computed or checked
    // (docs/DESIGN.md §7.2)
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    assert!(ch1.len() >= 2, "{} datagrams", ch1.len());
    assert!(ch1.iter().all(|d| d.len() <= 1200));
    let total: usize = ch1.iter().map(Vec::len).sum();
    let last = ch1.len() - 1;
    for (i, d) in ch1.into_iter().enumerate() {
        p.deliver(d);
        if i < last {
            // nothing is answered before the hello is whole
            assert!(p.replies.is_empty());
            assert_eq!(p.acceptor.pending_hellos(), 1);
        }
    }
    assert_eq!(p.pending, last);
    assert_eq!(p.replies.len(), 1);
    assert_eq!(p.acceptor.pending_hellos(), 0);
    assert_eq!(p.acceptor.pending_bytes(), 0);
    // RFC 9147 §5.1: within three times what the client sent
    assert!(p.replies[0].len() <= 3 * total);
    // the client sent a hybrid share: the HelloRetryRequest has the
    // cookie only (RFC 8446 §4.1.4)
    assert_eq!(hrr_group(&p.replies[0]), None);
    p.run();
    assert!(p.complete(), "{:?}", p.events);
    assert!(p.client.is_done());
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519_MLKEM768);
    assert_eq!(p.client.negotiated_group, Some(NamedGroup::X25519_MLKEM768));
    // ClientHello2 repeats both shares and adds the cookie: fragmented too
    assert!(p.pending >= 2 * last, "{}", p.pending);
    assert_eq!(p.acceptor.pending_hellos(), 0);
    // the echo works
    let mut out = vec![0u8; 2048];
    let n = p.client.send(b"hybrid", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(p.server_received, vec![b"hybrid".to_vec()]);
}

#[test]
fn fragments_in_any_order_with_duplicates() {
    // the buffered pool takes any order (a streamed hello takes its bytes
    // in order: `streamed_fragments_out_of_order_wait_for_the_retransmission`)
    let mut p = buffered_pair();
    let mut ch1 = p.client_output();
    ch1.reverse();
    // the last fragment twice before the first
    let dup = ch1[0].clone();
    ch1.insert(1, dup.clone());
    for d in ch1 {
        p.deliver(d);
    }
    assert_eq!(p.replies.len(), 1);
    // a duplicate after the hello is whole starts a new pending hello (a
    // whole retransmission gets another HelloRetryRequest, as an
    // unfragmented one does)
    p.deliver(dup);
    assert_eq!(p.replies.len(), 1);
    assert_eq!(p.acceptor.pending_hellos(), 1);
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519_MLKEM768);
}

#[test]
fn a_lost_fragment_is_recovered_by_the_clients_retransmission() {
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    // only the first fragment arrives
    p.deliver(ch1[0].clone());
    assert!(p.replies.is_empty());
    assert_eq!(p.acceptor.pending_hellos(), 1);
    // RFC 9147 §5.8.2: the client resends after 1 s, within the pool's
    // 10 s lifetime
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
    // and a lost fragment of ClientHello2
    let mut p = Pair::new(server_config(), hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    let ch2 = p.client_output();
    assert!(ch2.len() >= 2);
    p.deliver(ch2[ch2.len() - 1].clone());
    assert!(p.conn.is_none());
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
}

#[test]
fn a_pending_hello_expires() {
    // PoolConfig::lifetime, a keepalive: 5 s without new bytes
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    p.deliver(ch1[0].clone());
    assert_eq!(p.acceptor.pending_hellos(), 1);
    assert_eq!(p.acceptor.pending_streamed_hellos(), 1);
    p.acceptor
        .expire_pending(p.now + Duration::from_millis(4999));
    assert_eq!(p.acceptor.pending_hellos(), 1);
    p.acceptor.expire_pending(p.now + Duration::from_secs(5));
    assert_eq!(p.acceptor.pending_hellos(), 0);
    // the rest alone starts nothing (out of order, longer than the 64
    // bytes held) and is not answered
    p.now += Duration::from_secs(5);
    p.deliver(ch1[1].clone());
    assert!(p.replies.is_empty());
}

#[test]
fn the_hello_retry_request_asks_for_the_hybrid_group() {
    // docs/DESIGN.md §7.3: a client that lists X25519MLKEM768 but sent
    // only an X25519 share is asked for the hybrid share in the cookie
    // HelloRetryRequest, at no extra round trip
    let mut c = hybrid_client();
    c.key_shares = vec![NamedGroup::X25519];
    let mut p = Pair::new(server_config(), c);
    let ch1 = p.client_output();
    assert_eq!(ch1.len(), 1, "a classical hello fits one datagram");
    p.deliver(ch1[0].clone());
    assert_eq!(hrr_group(&p.replies[0]), Some(NamedGroup::X25519_MLKEM768));
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519_MLKEM768);
    // ClientHello2, with the hybrid share alone, is fragmented
    assert!(p.pending >= 1);
}

#[test]
fn the_hello_retry_request_asks_away_from_the_hybrid_group() {
    // a server without the hybrid group asks a client that sent only a
    // hybrid share for its preferred classical group
    let config = Arc::new(
        server_builder("server-p256")
            .with_groups(&[NamedGroup::SECP256R1, NamedGroup::X25519])
            .build()
            .unwrap(),
    );
    let mut c = hybrid_client();
    c.key_shares = vec![NamedGroup::X25519_MLKEM768];
    let mut p = Pair::new(config, c);
    for d in p.client_output() {
        p.deliver(d);
    }
    assert_eq!(hrr_group(&p.replies[0]), Some(NamedGroup::SECP256R1));
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().negotiated().group, NamedGroup::SECP256R1);
}

#[test]
fn the_servers_preference_picks_among_the_clients_shares() {
    // both shares sent: the server's order wins (docs/DESIGN.md §7.4)
    let config = Arc::new(
        server_builder("server-p256")
            .with_groups(&[NamedGroup::X25519, NamedGroup::X25519_MLKEM768])
            .build()
            .unwrap(),
    );
    let mut p = Pair::new(config, hybrid_client());
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519);
    let p = connected(server_config(), hybrid_client());
    assert_eq!(p.client.negotiated_group, Some(NamedGroup::X25519_MLKEM768));
}

#[test]
fn the_default_groups() {
    // docs/DESIGN.md §7.4: with the `mlkem` feature the hybrid group comes
    // first
    let expected: &[NamedGroup] = if cfg!(feature = "mlkem") {
        &[
            NamedGroup::X25519_MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
            NamedGroup::SECP384R1,
        ]
    } else {
        &[
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
            NamedGroup::SECP384R1,
        ]
    };
    assert_eq!(dtls13_handshake::DEFAULT_GROUPS, expected);
    let config = common::server_config();
    assert_eq!(config.groups().collect::<Vec<_>>(), expected);
}

/// A hybrid share with this ML-KEM part and this X25519 part.
fn hybrid_share(ek: Option<Vec<u8>>, x: [u8; 32]) -> Vec<u8> {
    let real = provider()
        .kx_group(NamedGroup::X25519_MLKEM768)
        .unwrap()
        .start()
        .unwrap();
    let mut share = ek.unwrap_or_else(|| real.share()[..1184].to_vec());
    share.extend_from_slice(&x);
    share
}

/// The alert ClientHello2 gets for a client with this misbehaviour.
fn alert_for_share(share: Vec<u8>) -> Option<AlertDescription> {
    let mut c = hybrid_client();
    c.key_shares = vec![NamedGroup::X25519_MLKEM768];
    c.misbehave.share_bytes = Some((NamedGroup::X25519_MLKEM768, share));
    let mut p = Pair::new(server_config(), c);
    for d in p.client_output() {
        p.deliver(d);
    }
    // ClientHello1 is not checked before the cookie: a HelloRetryRequest
    assert!(hrr_group(&p.replies[0]).is_none());
    p.server_to_client();
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.conn.is_none());
    p.replies.last().and_then(|r| plain_alert(r))
}

#[test]
fn an_invalid_hybrid_share_is_refused() {
    // RFC 10024 §4.3: "the all-zero shared secret check for X25519"; u = 0
    // and u = 1 are of small order (RFC 7748 §6.1)
    let mut one = [0u8; 32];
    one[0] = 1;
    for x in [[0u8; 32], one] {
        assert_eq!(
            alert_for_share(hybrid_share(None, x)),
            Some(AlertDescription::ILLEGAL_PARAMETER)
        );
    }
    // RFC 10024 §4.2: the FIPS 203 §7.2 encapsulation key check; a
    // coefficient of 4095 >= q
    let mut ek = hybrid_share(None, [9; 32])[..1184].to_vec();
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    assert_eq!(
        alert_for_share(hybrid_share(Some(ek), [9; 32])),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
    // the wrong length (RFC 8446 §4.2.8: illegal_parameter)
    let mut short = hybrid_share(None, [9; 32]);
    short.pop();
    assert_eq!(
        alert_for_share(short),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
    // a valid share works the same way
    let mut c = hybrid_client();
    c.key_shares = vec![NamedGroup::X25519_MLKEM768];
    let p = connected(server_config(), c);
    assert_eq!(p.client.negotiated_group, Some(NamedGroup::X25519_MLKEM768));
}

#[test]
fn forged_fragments_do_not_disturb_the_genuine_hello() {
    // the pool keeps unauthenticated bytes. A fragment that claims another
    // length is another pending hello, and within an address the hello
    // with the fewest bytes goes first, so small forgeries of other
    // lengths never push the genuine hello out
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    let (_, mseq, _, _) = plain_handshake(&ch1[0]).unwrap();
    p.deliver(ch1[0].clone());
    for len in 3000..3010 {
        p.deliver(fragment(0, mseq, len, 0, &[0x42; 100]));
    }
    for d in &ch1[1..] {
        p.deliver(d.clone());
    }
    assert_eq!(p.replies.len(), 1);
    p.run();
    assert!(p.complete());
    // buffered: a forgery of the same length with other bytes replaces
    // what it overlaps (last writer wins, dtls13-fragment); the genuine
    // retransmission replaces it again
    let mut p = buffered_pair();
    let ch1 = p.client_output();
    let (_, mseq, _, body) = plain_handshake(&ch1[0]).unwrap();
    let total = {
        let recs = plain_records(&ch1[0]);
        let f = dtls13_codec::handshake_fragments(&recs[0].3)
            .next()
            .unwrap()
            .unwrap();
        f.length as usize
    };
    p.deliver(ch1[0].clone());
    p.deliver(fragment(0, mseq, total, 0, &vec![0x42; body.len()]));
    for d in &ch1[1..] {
        p.deliver(d.clone());
    }
    assert!(p.replies.is_empty());
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
    // streamed: a new head starts the hello again (last writer wins for
    // heads), here with junk that is then dropped; the client's
    // retransmission completes the hello
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    let (_, mseq, _, body) = plain_handshake(&ch1[0]).unwrap();
    p.deliver(ch1[0].clone());
    p.deliver(fragment(0, mseq, total, 0, &vec![0x42; body.len()]));
    for d in &ch1[1..] {
        p.deliver(d.clone());
    }
    assert!(p.replies.is_empty());
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
}

fn spoofed(i: u32) -> dtls13_cookie::ClientAddress {
    dtls13_cookie::ClientAddress::from(std::net::SocketAddr::from((
        [10, (i >> 16) as u8, (i >> 8) as u8, i as u8],
        1000,
    )))
}

#[test]
fn a_flood_of_fragments_stays_within_the_pool() {
    // docs/DESIGN.md §5.4: 1 MiB in all. Once the pool is full, a new
    // hello must score higher (a larger share of its claimed length) than
    // the lowest pending one; so a genuine hello that arrives after a
    // flood of small claims still completes
    let mut p = buffered_pair();
    let now = p.now;
    let max = p.acceptor.pool_config().max_bytes;
    let mut out = vec![0u8; 4096];
    let mut kept = 0;
    for i in 0..3000u32 {
        let d = fragment(0, 0, 8000, 0, &[1; 100]);
        match p.acceptor.accept(now, &spoofed(i), &d, &mut out) {
            Accept::Pending => kept += 1,
            Accept::Drop(DropReason::Fragmented) => {}
            other => panic!("{other:?}"),
        }
        assert!(p.acceptor.pending_bytes() <= max);
    }
    assert_eq!(kept, max / (8000 + ENTRY_OVERHEAD));
    assert_eq!(p.acceptor.pending_hellos(), kept);
    p.run();
    assert!(p.complete());
}

#[test]
fn a_flood_between_the_fragments_of_a_hello() {
    // the review's probe: 26-byte datagrams from spoofed addresses, each a
    // one-byte fragment claiming 8 KiB, between the genuine hello's
    // fragments. With the oldest evicted first, 114 of them pushed the
    // genuine hello out; ranked by the share received, it stays
    let mut out = vec![0u8; 4096];
    for n in [100u32, 114, 1000, 20_000] {
        let mut p = Pair::new(server_config(), hybrid_client());
        let ch1 = p.client_output();
        let now = p.now;
        p.deliver(ch1[0].clone());
        let d = fragment(0, 0, 8192, 0, &[1]);
        assert_eq!(d.len(), 26);
        for i in 0..n {
            let _ = p.acceptor.accept(now, &spoofed(i), &d, &mut out);
            assert!(p.acceptor.pending_bytes() <= p.acceptor.pool_config().max_bytes);
        }
        for x in &ch1[1..] {
            p.deliver(x.clone());
        }
        assert_eq!(p.replies.len(), 1, "{n}: the genuine hello was pushed out");
        p.run();
        assert!(p.complete(), "{n}");
    }
}

#[test]
fn stale_hellos_give_way() {
    // hellos that score high but never complete hold the pool for
    // STALE_AFTER at most: after that a new hello may take their room
    // (buffered; streamed: `what_it_costs_now`)
    let mut p = buffered_pair();
    let max = p.acceptor.pool_config().max_bytes;
    let mut out = vec![0u8; 4096];
    let body = vec![1u8; 1400];
    let mut i = 0;
    while p.acceptor.pending_bytes() + 1500 + ENTRY_OVERHEAD <= max {
        let d = fragment(0, 0, 1500, 0, &body);
        let _ = p.acceptor.accept(p.now, &spoofed(i), &d, &mut out);
        i += 1;
    }
    // full of hellos 93 % received: a genuine first fragment (about 80 %
    // of its hello) is refused ...
    let ch1 = p.client_output();
    p.deliver(ch1[0].clone());
    assert_eq!(p.acceptor.pending_hellos(), i as usize);
    assert!(p.drops.contains(&DropReason::Fragmented));
    // ... until they are older than STALE_AFTER
    p.now += dtls13_handshake::STALE_AFTER;
    for x in ch1 {
        p.deliver(x);
    }
    assert_eq!(p.replies.len(), 1);
    p.run();
    assert!(p.complete());
}

#[test]
fn one_address_holds_at_most_four_hellos() {
    let mut a = buffered_acceptor(server_config());
    let now = Instant::now();
    for seq in 0..10u16 {
        let (r, _) = accept(&mut a, now, &fragment(0, seq, 1500, 0, &[1; 100]));
        // the fifth and later score no higher: refused, the first four stay
        if seq < 4 {
            assert!(matches!(r, Accept::Pending));
        } else {
            assert!(matches!(r, Accept::Drop(DropReason::Fragmented)));
        }
        assert!(a.pending_hellos() <= 4);
    }
    // a hello with a larger share received takes the room of the newest
    let (r, _) = accept(&mut a, now, &fragment(0, 20, 1500, 0, &[1; 1000]));
    assert!(matches!(r, Accept::Pending));
    assert_eq!(a.pending_hellos(), 4);
    // and at most 16 KiB of claimed bytes
    let (r, _) = accept(&mut a, now, &fragment(0, 21, 8192, 0, &[1; 8000]));
    assert!(matches!(r, Accept::Pending));
    let (r, _) = accept(&mut a, now, &fragment(0, 22, 8192, 0, &[1; 8100]));
    assert!(matches!(r, Accept::Pending));
    assert!(a.pending_bytes() <= 2 * (8192 + ENTRY_OVERHEAD));
    // past the longest hello taken
    let (r, _) = accept(&mut a, now, &fragment(0, 23, 8193, 0, &[1; 100]));
    assert!(matches!(r, Accept::Drop(DropReason::Fragmented)));
}

#[test]
fn the_pool_can_be_turned_off_and_bounded() {
    let mut off = PoolConfig::default();
    off.max_bytes = 0;
    let mut a = acceptor(server_config()).with_pool_config(off).unwrap();
    let mut c = TestClient::new(provider(), hybrid_client());
    let ch1 = flight(&mut c, Instant::now());
    let (r, _) = accept(&mut a, Instant::now(), &ch1[0]);
    assert!(matches!(r, Accept::Drop(DropReason::Fragmented)), "{r:?}");
    let mut bad = PoolConfig::default();
    bad.tuning.max_hello_len = 100_000;
    assert!(acceptor(server_config()).with_pool_config(bad).is_err());
}

#[test]
fn the_reply_to_a_reassembled_hello_is_the_reply_to_the_hello() {
    // buffered; the streamed equivalent is
    // `a_streamed_hello_gets_the_reply_of_the_whole_hello`
    // the pool changes nothing but when the hello is answered: the same
    // HelloRetryRequest body, within three times the fragments' bytes
    let body = hello_body(hybrid_client());
    let now = Instant::now();
    let mut a = buffered_acceptor(server_config());
    let whole = client::plaintext_handshake(HandshakeType::CLIENT_HELLO, 0, 5, &body);
    let (_, reply) = accept(&mut a, now, &whole);
    let (_, _, _, expected) = plain_handshake(&reply).unwrap();
    for cuts in [vec![1], vec![700], vec![100, 900, 1300], vec![34, 35, 36]] {
        let frags = fragments(5, 0, &body, &cuts);
        let total: usize = frags.iter().map(Vec::len).sum();
        let mut replies = Vec::new();
        for f in frags.iter().rev() {
            if let (Accept::Reply(_), r) = accept(&mut a, now, f) {
                replies.push(r);
            }
        }
        assert_eq!(replies.len(), 1, "{cuts:?}");
        let (seq, mseq, _, got) = plain_handshake(&replies[0]).unwrap();
        assert_eq!(got, expected, "{cuts:?}");
        assert_eq!(mseq, 0);
        // the record number of the hello's last record (RFC 6347 §4.2.1
        // reuse, docs/DESIGN.md §3.12)
        assert_eq!(seq, 5 + frags.len() as u64 - 1);
        assert!(replies[0].len() <= 3 * total);
    }
}

#[test]
fn a_retransmitted_fragment_goes_to_its_connection() {
    // RFC 9147 §5.8.1 case 3 and §5.11: a fragment of the connection's own
    // ClientHello is a retransmission; a fragment of another hello is a
    // new association
    let mut p = Pair::new(server_config(), hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    let ch2 = p.client_output();
    for d in &ch2 {
        p.deliver(d.clone());
    }
    let conn = p.conn.as_deref().unwrap();
    for d in &ch2 {
        assert_eq!(Acceptor::route(d, Some(conn)), Route::Connection);
    }
    // given to the connection, a retransmitted later fragment resends its
    // flight and is no new association
    let before = p.conn().stats().retransmissions;
    p.deliver(ch2[1].clone());
    assert_eq!(p.conn().stats().retransmissions, before + 1);
    assert!(
        !p.events
            .contains(&dtls13_handshake::Event::NewAssociationRequested)
    );
    // the same fragment with one byte changed goes to the connection too,
    // which compares it: from then on the hello's fragments go to the
    // acceptor
    let mut forged = ch2[1].clone();
    let n = forged.len();
    forged[n - 1] ^= 1;
    assert_eq!(
        Acceptor::route(&forged, p.conn.as_deref()),
        Route::Connection
    );
    p.deliver(forged);
    for d in &ch2 {
        assert_eq!(
            Acceptor::route(d, p.conn.as_deref()),
            Route::AcceptRequiringCookie
        );
    }
    // once the handshake is over only the first fragment (its random)
    // identifies the hello
    p.run();
    assert!(p.complete());
    let conn = p.conn.as_deref().unwrap();
    assert_eq!(Acceptor::route(&ch2[0], Some(conn)), Route::Connection);
    assert_eq!(
        Acceptor::route(&ch2[1], Some(conn)),
        Route::AcceptRequiringCookie
    );
}

#[test]
fn a_wrongly_joined_hello_is_replaced() {
    // the review's probe: a forged fragment of the right length fills the
    // missing range of ClientHello2 with garbage, so the connection is
    // made from a hello the client never sent and the client cannot
    // decrypt its flight. The client's retransmission differs from that
    // hello: the connection disowns it, the next retransmission goes to
    // the pool whole, and its validated connection replaces the bad one
    let mut p = Pair::new(server_config(), hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    let ch2 = p.client_output();
    assert!(ch2.len() >= 2);
    let (_, mseq, _, _) = plain_handshake(&ch2[0]).unwrap();
    let last = &ch2[ch2.len() - 1];
    let recs = plain_records(last);
    let f = dtls13_codec::handshake_fragments(&recs[0].3)
        .next()
        .unwrap()
        .unwrap();
    let (len, off, flen) = (
        f.length as usize,
        f.fragment_offset as usize,
        f.fragment.len(),
    );
    for d in &ch2[..ch2.len() - 1] {
        p.deliver(d.clone());
    }
    // the genuine bytes but for the last 32: the X25519 share, the last
    // share of the test client's key_share, the last extension
    let mut forged = f.fragment.to_vec();
    forged[flen - 32..].fill(0x42);
    p.deliver(fragment(99, mseq, len, off, &forged));
    let bad = p.conn().client_random();
    assert_eq!(bad, p.client.random());
    // the genuine last fragment differs from the hello the connection has
    p.deliver(last.clone());
    for _ in 0..6 {
        p.advance(Duration::from_secs(8));
        p.run();
        if p.client.is_done() {
            break;
        }
    }
    assert!(p.client.is_done(), "{:?}", p.client.state);
    assert!(p.complete());
}

#[test]
fn a_new_association_in_fragments_replaces_the_old_one() {
    // RFC 9147 §5.11 with a fragmented hello: the fragments go to the
    // pool, the hello gets a HelloRetryRequest, and the validated
    // connection replaces the old one
    let mut p = connected(server_config(), hybrid_client());
    let old_random = p.conn().client_random();
    p.client = TestClient::new(provider(), hybrid_client());
    p.run();
    assert!(p.client.is_done());
    assert_ne!(p.conn().client_random(), old_random);
}

#[test]
fn without_a_cookie_the_budget_counts_every_fragment() {
    // CookiePolicy::WhenNeeded: the connection's budget is three times
    // the bytes of all the hello's datagrams (RFC 9147 §5.1)
    let config = Arc::new(
        server_builder("server-ed25519")
            .with_groups(&[NamedGroup::X25519_MLKEM768, NamedGroup::X25519])
            .with_mtu(1400)
            .build()
            .unwrap(),
    );
    let a = Acceptor::with_config(config, CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    // a padded hello (RFC 7685) in three datagrams: twice the flight fits
    // in three times all of them, not in three times one
    let mut c = hybrid_client();
    c.extra_extensions = vec![(21, vec![0; 1400])];
    let mut p = Pair::with_acceptor(a, c);
    let ch1 = p.client_output();
    assert!(ch1.len() >= 3, "{}", ch1.len());
    let total: usize = ch1.iter().map(Vec::len).sum();
    let largest = ch1.iter().map(Vec::len).max().unwrap();
    for d in ch1 {
        p.deliver(d);
    }
    assert!(p.replies.is_empty(), "no HelloRetryRequest");
    let flight = p.server_output();
    let sent: usize = flight.iter().map(Vec::len).sum();
    for mut d in flight {
        p.client.handle_datagram(p.now, &mut d);
    }
    assert!(sent <= 3 * total, "{sent} > 3 x {total}");
    assert!(
        2 * sent > 3 * largest,
        "the flight needed more than one datagram's budget"
    );
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519_MLKEM768);
}

mod properties {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    fn peer(i: u8) -> dtls13_cookie::ClientAddress {
        dtls13_cookie::ClientAddress::from(std::net::SocketAddr::from(([203, 0, 113, i], 4000)))
    }

    /// The hybrid hello body and the HelloRetryRequest body it gets.
    fn genuine() -> &'static (Vec<u8>, Vec<u8>) {
        static G: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        G.get_or_init(|| {
            let body = hello_body(hybrid_client());
            let mut a = acceptor(server_config());
            let whole = client::plaintext_handshake(HandshakeType::CLIENT_HELLO, 0, 0, &body);
            let mut out = vec![0u8; 4096];
            let Accept::Reply(n) = a.accept(Instant::now(), &peer(0), &whole, &mut out) else {
                panic!()
            };
            let (_, _, _, hrr) = plain_handshake(&out[..n]).unwrap();
            (body, hrr)
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// A genuine hello cut anywhere, delivered in any order, with
        /// duplicates and with junk fragments of other addresses in
        /// between, gets the HelloRetryRequest the whole hello gets, and
        /// only that.
        #[test]
        fn any_fragmentation_gives_the_same_reply(
            cuts in proptest::collection::vec(1usize..1500, 1..6),
            order in any::<prop::sample::Index>(),
            dups in proptest::collection::vec(any::<prop::sample::Index>(), 0..4),
            junk in proptest::collection::vec((1u8..20, 0u16..3, 1u32..9000, 0u32..9000, 0usize..300), 0..30),
        ) {
            let (body, expected) = genuine();
            let mut frags = fragments(1, 0, body, &cuts);
            // a permutation from one index: rotate, then reverse half the time
            let k = order.index(frags.len());
            frags.rotate_left(k);
            if k % 2 == 1 {
                frags.reverse();
            }
            for d in &dups {
                let f = frags[d.index(frags.len())].clone();
                frags.insert(d.index(frags.len() + 1), f);
            }
            let mut a = buffered_acceptor(server_config());
            let now = Instant::now();
            let mut out = vec![0u8; 4096];
            let mut replies = 0;
            let mut junk = junk.into_iter();
            let mut received = 0;
            for f in &frags {
                if let Some((who, seq, len, off, n)) = junk.next() {
                    let off = off.min(len - 1);
                    let n = n.min((len - off) as usize);
                    let d = fragment(9, seq, len as usize, off as usize, &vec![0x5a; n]);
                    let r = a.accept(now, &peer(who), &d, &mut out);
                    prop_assert!(!matches!(r, Accept::New { .. }), "a connection from junk");
                    if let Accept::Reply(m) = r {
                        prop_assert!(m <= 3 * d.len());
                    }
                }
                received += f.len();
                match a.accept(now, &peer(0), f, &mut out) {
                    Accept::Reply(m) => {
                        replies += 1;
                        prop_assert!(m <= 3 * received);
                        let (_, _, _, got) = plain_handshake(&out[..m]).unwrap();
                        prop_assert_eq!(&got, expected);
                        received = 0;
                    }
                    Accept::Pending => {}
                    other => prop_assert!(false, "{:?}", other),
                }
                prop_assert!(a.pending_bytes() <= a.pool_config().max_bytes);
            }
            prop_assert!(replies >= 1);
        }

        /// Arbitrary ClientHello fragments from a few addresses into a
        /// small pool, over time: the bounds always hold, nothing is
        /// answered beyond three times what the address sent, and no
        /// connection is made.
        #[test]
        fn the_pool_bounds_hold(
            ops in proptest::collection::vec(
                (0u8..6, 0u16..4, 1u32..1200, 0u32..1200, 0usize..400, 0u64..400),
                1..200,
            ),
        ) {
            let mut config = PoolConfig::default();
            config.max_bytes = 4 * (1000 + ENTRY_OVERHEAD);
            config.tuning.max_bytes_per_address = 1500;
            config.tuning.max_hello_len = 1000;
            config.lifetime = Duration::from_millis(300);
            let mut a = acceptor(server_config()).with_pool_config(config.clone()).unwrap();
            let mut now = Instant::now();
            let mut out = vec![0u8; 4096];
            let mut sent: HashMap<u8, usize> = HashMap::new();
            for (who, seq, len, off, n, dt) in ops {
                now += Duration::from_millis(dt);
                let off = off.min(len.saturating_sub(1));
                let n = n.min((len - off) as usize);
                let d = fragment(0, seq, len as usize, off as usize, &vec![0xa5; n]);
                *sent.entry(who).or_default() += d.len();
                match a.accept(now, &peer(who), &d, &mut out) {
                    Accept::Reply(m) => prop_assert!(m <= 3 * sent[&who]),
                    Accept::New { .. } => prop_assert!(false, "a connection"),
                    _ => {}
                }
                prop_assert!(a.pending_bytes() <= config.max_bytes);
                prop_assert!(a.pending_hellos() <= config.max_bytes / ENTRY_OVERHEAD);
                prop_assert!(a.pending_hellos() <= 6 * config.tuning.max_hellos_per_address);
            prop_assert!(config.tuning.max_hellos_per_address == 4);
            }
            a.expire_pending(now + config.lifetime);
            prop_assert_eq!(a.pending_hellos(), 0);
            prop_assert_eq!(a.pending_bytes(), 0);
        }
    }
}

#[test]
fn a_restart_during_the_handshake_replaces_the_connection() {
    // a client that restarts from the same address and port before the
    // server's flight arrived: its ClientHello2 has the length of the old
    // one, so the connection compares it, disowns its own hello, and the
    // restarted client's retransmission makes the connection that
    // replaces the old one (RFC 9147 §5.11)
    let mut p = Pair::new(server_config(), hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    for d in p.client_output() {
        p.deliver(d);
    }
    let _ = p.server_output();
    let old = p.conn().client_random();
    p.client = TestClient::new(provider(), hybrid_client());
    for _ in 0..4 {
        p.run();
        if p.client.is_done() {
            break;
        }
        p.advance(Duration::from_secs(2));
    }
    assert!(p.client.is_done(), "{:?}", p.client.state);
    assert_ne!(p.conn().client_random(), old);
}

/// One record with several ClientHello fragments: (message_seq, length,
/// offset, bytes).
fn fragments_in_one_record(seq: u64, list: &[(u16, usize, usize, &[u8])]) -> Vec<u8> {
    let mut hs = Vec::new();
    for &(message_seq, length, offset, bytes) in list {
        let f = HandshakeFragment {
            msg_type: HandshakeType::CLIENT_HELLO,
            length: length as u32,
            message_seq,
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

/// One host, many ports: no spoofing needed.
fn port(i: u32) -> dtls13_cookie::ClientAddress {
    dtls13_cookie::ClientAddress::from(std::net::SocketAddr::from((
        [203, 0, 113, 7],
        1024 + i as u16,
    )))
}

#[test]
fn short_claims_are_refused() {
    // DEFAULT_POOL_MIN_HELLO_LEN: a ClientHello shorter than 256 bytes is
    // never fragmented by a real client
    let mut a = buffered_acceptor(server_config());
    let now = Instant::now();
    let (r, _) = accept(&mut a, now, &fragment(0, 0, 255, 0, &[1; 200]));
    assert!(matches!(r, Accept::Drop(DropReason::Fragmented)));
    let (r, _) = accept(&mut a, now, &fragment(0, 0, 256, 0, &[1; 200]));
    assert!(matches!(r, Accept::Pending));
}

#[test]
fn nearly_complete_short_claims_do_not_outrank_a_genuine_hello() {
    // the second review's probe: hellos that claim little and send nearly
    // all of it (here 255 of the shortest 256 bytes, four per datagram,
    // message_seq 0 to 3, from 128 ports of one host) fill the pool. The
    // rank counts what each hello is charged (its length plus
    // ENTRY_OVERHEAD), so they rank far below a genuine fragment of a
    // path's MTU: the genuine hello is taken and completes, at once and
    // just before the flood would go stale
    for wait in [Duration::ZERO, Duration::from_millis(1999)] {
        let mut p = buffered_pair();
        let start = p.now;
        let max = p.acceptor.pool_config().max_bytes;
        let mut out = vec![0u8; 4096];
        let bytes = [1u8; 255];
        let d = fragments_in_one_record(
            0,
            &(0..4).map(|s| (s, 256, 0, &bytes[..])).collect::<Vec<_>>(),
        );
        assert!(d.len() < 1100);
        // (128 ports filled it with M10's 2 KiB ENTRY_OVERHEAD; 200 now)
        for i in 0..200 {
            let _ = p.acceptor.accept(start, &port(i), &d, &mut out);
        }
        assert!(
            p.acceptor.pending_hellos() >= 450,
            "{}",
            p.acceptor.pending_hellos()
        );
        assert!(p.acceptor.pending_bytes() + 1500 + ENTRY_OVERHEAD > max);
        p.now = start + wait;
        let ch1 = p.client_output();
        for x in ch1 {
            p.deliver(x);
        }
        assert_eq!(p.replies.len(), 1, "{wait:?}");
        p.run();
        assert!(p.complete(), "{wait:?}");
    }
}

#[test]
fn a_ladder_of_claims_does_not_push_out_a_genuine_hello() {
    // the second review's ladder: claims of 256, 257, 258 ... bytes, each
    // nearly complete, each outranking the one before, sent between the
    // fragments of a genuine hello. Below about 1.4 KB a claim ranks below
    // the genuine first fragment, so the genuine hello stays
    let mut p = Pair::new(server_config(), hybrid_client());
    let now = p.now;
    let mut out = vec![0u8; 4096];
    let ch1 = p.client_output();
    p.deliver(ch1[0].clone());
    let bytes = vec![1u8; 1300];
    for i in 0..1000u32 {
        let len = 256 + i as usize;
        let d = fragment(0, 0, len.min(1301), 0, &bytes[..len.min(1301) - 1]);
        let _ = p.acceptor.accept(now, &port(i), &d, &mut out);
    }
    for x in &ch1[1..] {
        p.deliver(x.clone());
    }
    assert_eq!(p.replies.len(), 1);
    p.run();
    assert!(p.complete());
}

#[test]
fn what_it_costs_to_hold_the_pool() {
    // the honest limit (docs/DESIGN.md §7, "As implemented (M10)"): hellos
    // that rank above a genuine first fragment must send more per byte
    // charged than the genuine client does. 2000-byte claims with 1999
    // bytes sent rank above it; about 260 of them (520 KB on the wire)
    // fill 1 MiB, and a genuine hello is refused until they go stale
    // (STALE_AFTER, 2 s): holding the pool costs about 260 KB/s (2 Mbit/s).
    // That is the buffered pool of M10; `what_it_costs_now` measures the
    // defaults
    let mut p = buffered_pair();
    let start = p.now;
    let mut out = vec![0u8; 4096];
    let bytes = vec![1u8; 1999];
    let mut sent = 0;
    let mut i = 0;
    while p.acceptor.pending_bytes() + 2000 + ENTRY_OVERHEAD <= p.acceptor.pool_config().max_bytes {
        let d = fragment(0, 0, 2000, 0, &bytes);
        sent += d.len();
        let _ = p.acceptor.accept(start, &port(i), &d, &mut out);
        i += 1;
    }
    assert!(sent > 500_000, "{sent}");
    let ch1 = p.client_output();
    p.deliver(ch1[0].clone());
    assert!(p.drops.contains(&DropReason::Fragmented));
    // once they are stale the genuine hello is taken again
    p.now = start + dtls13_handshake::STALE_AFTER;
    for x in ch1 {
        p.deliver(x);
    }
    assert_eq!(p.replies.len(), 1);
    p.run();
    assert!(p.complete());
}

// ------------------------------------------------------------------ streaming

/// A ClientHello1 body of exactly `len` bytes that the codec decodes (an
/// X25519 share, padded): what a forger who wants to stay in the streamed
/// pool must send.
fn valid_body(len: usize) -> Vec<u8> {
    let mut c = ClientConfig::new();
    c.extra_extensions = vec![(21, Vec::new())];
    let base = hello_body(c.clone()).len();
    assert!(len >= base, "{len} < {base}");
    c.extra_extensions = vec![(21, vec![0; len - base])];
    let b = hello_body(c);
    assert_eq!(b.len(), len);
    b
}

#[test]
fn streamed_fragments_out_of_order_wait_for_the_retransmission() {
    // a streamed hello takes its bytes in order: the tail before the head
    // (300 bytes, more than the 64 held) is dropped, the head is kept, and
    // the client's retransmission completes the hello
    let mut p = Pair::new(server_config(), hybrid_client());
    let mut ch1 = p.client_output();
    assert_eq!(ch1.len(), 2);
    ch1.reverse();
    for d in ch1 {
        p.deliver(d);
    }
    assert!(p.replies.is_empty());
    assert_eq!(p.acceptor.pending_streamed_hellos(), 1);
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519_MLKEM768);
}

#[test]
fn a_tail_is_held_only_after_the_head() {
    // nothing is held before the first bytes are taken (a planted
    // fragment would wait for the client's head); after them, a fragment
    // past a gap within PoolTuning::max_out_of_order_bytes (64) is held
    // and taken when the gap closes
    let body = hello_body(hybrid_client());
    let (a1, a2) = (700, body.len() - 40);
    let frags = fragments(3, 0, &body, &[a1, a2]);
    let mut a = acceptor(server_config());
    let now = Instant::now();
    let (r, _) = accept(&mut a, now, &frags[2]);
    assert!(matches!(r, Accept::Drop(DropReason::Fragmented)), "{r:?}");
    assert_eq!(a.pending_hellos(), 0);
    let (r, _) = accept(&mut a, now, &frags[0]);
    assert!(matches!(r, Accept::Pending), "{r:?}");
    let (r, _) = accept(&mut a, now, &frags[2]);
    assert!(matches!(r, Accept::Pending), "{r:?}");
    let (r, reply) = accept(&mut a, now, &frags[1]);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    // the record number of the hello's last record
    assert_eq!(plain_handshake(&reply).unwrap().0, 5);
    // with no allowance the tail is dropped
    let mut c = PoolConfig::default();
    c.tuning.max_out_of_order_bytes = 0;
    let mut a = acceptor(server_config()).with_pool_config(c).unwrap();
    let _ = accept(&mut a, now, &frags[0]);
    let (r, _) = accept(&mut a, now, &frags[2]);
    assert!(matches!(r, Accept::Pending), "{r:?}");
    let (r, _) = accept(&mut a, now, &frags[1]);
    assert!(matches!(r, Accept::Pending), "{r:?}");
}

/// The HelloRetryRequest the whole `body` gets.
fn whole_reply(body: &[u8]) -> Vec<u8> {
    let whole = client::plaintext_handshake(HandshakeType::CLIENT_HELLO, 0, 0, body);
    let (_, reply) = accept(
        &mut buffered_acceptor(server_config()),
        Instant::now(),
        &whole,
    );
    plain_handshake(&reply).unwrap().3
}

#[test]
fn a_planted_head_does_not_poison_a_streamed_hello() {
    // the review's probe (a): a blind spoofer who knows the client's
    // address, port and hello length plants a valid start (another
    // random) before the client's head. The client's head starts the
    // hello again, and the reply is the whole hello's
    let body = hello_body(hybrid_client());
    let expected = whole_reply(&body);
    let mut forged = valid_body(body.len());
    forged[2] ^= 0xff;
    let frags = fragments(1, 0, &body, &[1100]);
    let mut a = acceptor(server_config());
    let now = Instant::now();
    let (r, _) = accept(&mut a, now, &fragment(0, 0, body.len(), 0, &forged[..100]));
    assert!(matches!(r, Accept::Pending), "{r:?}");
    let _ = accept(&mut a, now, &frags[0]);
    let (r, reply) = accept(&mut a, now, &frags[1]);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert_eq!(plain_handshake(&reply).unwrap().3, expected);
    // and a planted head after the client's: the client's retransmission
    // wins
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    let len = p_len(&ch1[0]);
    let forged = {
        let mut f = valid_body(len);
        f[2] ^= 0xff;
        f
    };
    p.deliver(ch1[0].clone());
    p.deliver(fragment(0, 0, len, 0, &forged[..100]));
    for d in &ch1[1..] {
        p.deliver(d.clone());
    }
    assert!(p.replies.is_empty());
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
}

/// The claimed length of a ClientHello fragment datagram.
fn p_len(d: &[u8]) -> usize {
    let recs = plain_records(d);
    let f = dtls13_codec::handshake_fragments(&recs[0].3)
        .next()
        .unwrap()
        .unwrap();
    f.length as usize
}

#[test]
fn a_planted_fragment_does_not_poison_a_streamed_hello() {
    // the review's probe (b): a short forged fragment at the client's
    // fragment boundary, planted before the head, used to be held and
    // then taken (a wrong Hash(ClientHello1), found only at Finished). Now
    // nothing is held before the head; and a forged copy of a range taken
    // drops the hello instead of being ignored, so the client's
    // retransmission rebuilds it
    let mut p = Pair::new(server_config(), hybrid_client());
    let ch1 = p.client_output();
    let len = p_len(&ch1[0]);
    let first = plain_handshake(&ch1[0]).map(|(_, _, _, b)| b.len());
    let boundary = {
        let recs = plain_records(&ch1[1]);
        dtls13_codec::handshake_fragments(&recs[0].3)
            .next()
            .unwrap()
            .unwrap()
            .fragment_offset as usize
    };
    let _ = first;
    p.deliver(fragment(9, 0, len, boundary, &[0x41; 40]));
    for d in ch1.clone() {
        p.deliver(d);
    }
    assert_eq!(p.replies.len(), 1);
    p.run();
    assert!(p.complete(), "{:?}", p.events);
    // a forged copy of a taken middle range (three fragments): dropped,
    // rebuilt by the retransmission
    let mut c = hybrid_client();
    c.mtu = 600;
    let mut p = Pair::new(server_config(), c);
    let ch1 = p.client_output();
    assert!(ch1.len() >= 3);
    p.deliver(ch1[0].clone());
    p.deliver(ch1[1].clone());
    let mut forged = ch1[1].clone();
    let n = forged.len();
    forged[n - 1] ^= 1;
    p.deliver(forged);
    assert_eq!(p.acceptor.pending_hellos(), 0);
    assert!(p.drops.contains(&DropReason::Malformed));
    for d in &ch1[2..] {
        p.deliver(d.clone());
    }
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
}

#[test]
fn long_name_lists_are_answered_after_the_retransmission() {
    // the review's item 3: certificate_authorities before ALPN, together
    // more than is kept for ChooseConfig. The skeleton would show fewer
    // names than ClientHello2 does, so a ChooseConfig could choose another
    // configuration for ClientHello1; such a hello is not answered from
    // the stream, its address is remembered, and the retransmission is
    // buffered whole and answered as the whole hello is
    use dtls13_codec::{
        CipherSuite, ClientHello, DistinguishedName, Encode, Extensions, KeyShareEntry, List,
        ProtocolName, ProtocolVersion, SignatureScheme,
    };
    let dns = [
        DistinguishedName(&[0x30; 200]),
        DistinguishedName(&[0x31; 200]),
    ];
    let names: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("protocol-{i:02}").into_bytes())
        .collect();
    let alpn: Vec<ProtocolName<'_>> = names.iter().map(|n| ProtocolName(n)).collect();
    let share = vec![7u8; 1216];
    let x = vec![9u8; 32];
    let shares = [
        KeyShareEntry {
            group: NamedGroup::X25519_MLKEM768,
            key_exchange: &share,
        },
        KeyShareEntry {
            group: NamedGroup::X25519,
            key_exchange: &x,
        },
    ];
    let groups = [NamedGroup::X25519_MLKEM768, NamedGroup::X25519];
    let versions = [ProtocolVersion::DTLS1_3];
    let schemes = [SignatureScheme::ECDSA_SECP256R1_SHA256];
    let ext = [
        Extension::SupportedVersions(List::from_items(&versions)),
        Extension::SupportedGroups(List::from_items(&groups)),
        Extension::SignatureAlgorithms(List::from_items(&schemes)),
        Extension::CertificateAuthorities(List::from_items(&dns)),
        Extension::Alpn(List::from_items(&alpn)),
        Extension::KeyShareClient(List::from_items(&shares)),
    ];
    let suites = [CipherSuite::TLS_AES_128_GCM_SHA256];
    let body = ClientHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: [5; 32],
        legacy_session_id: &[],
        cookie: &[],
        cipher_suites: List::from_items(&suites),
        compression_methods: &[0],
        extensions: Some(Extensions::new(&ext)),
    }
    .encode_to_vec()
    .unwrap();
    let expected = whole_reply(&body);
    let mut a = Acceptor::new(
        Arc::new(server_config()),
        CookiePolicy::Always(cookie_keys()),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let now = Instant::now();
    let frags = fragments(1, 0, &body, &[1100]);
    let _ = accept(&mut a, now, &frags[0]);
    let (r, _) = accept(&mut a, now, &frags[1]);
    assert!(
        matches!(r, Accept::Drop(DropReason::RetryBuffered)),
        "{r:?}"
    );
    assert!(a.recently_retried(now, &client_address()));
    let frags = fragments(3, 0, &body, &[1100]);
    let _ = accept(&mut a, now, &frags[0]);
    assert_eq!(a.pending_streamed_hellos(), 0);
    let (r, reply) = accept(&mut a, now, &frags[1]);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert_eq!(plain_handshake(&reply).unwrap().3, expected);
}

#[test]
fn a_streamed_hello_gets_the_reply_of_the_whole_hello() {
    // the HelloRetryRequest (and so the cookie: Hash(ClientHello1) and the
    // binding) of a streamed hello is the one the whole hello gets, for
    // any cuts, duplicates included, with one configuration (the hash of
    // its suite only) and with a chooser (every hash)
    for client in [hybrid_client(), {
        let mut c = hybrid_client();
        c.server_name = Some("server.test".into());
        c.alpn = vec![b"h3".to_vec(), b"echo".to_vec()];
        c.suites = vec![
            dtls13_codec::CipherSuite::TLS_AES_256_GCM_SHA384,
            dtls13_codec::CipherSuite::TLS_AES_128_GCM_SHA256,
        ];
        c
    }] {
        let body = hello_body(client);
        let now = Instant::now();
        let whole = client::plaintext_handshake(HandshakeType::CLIENT_HELLO, 0, 5, &body);
        let (_, reply) = accept(&mut buffered_acceptor(server_config()), now, &whole);
        let (_, _, _, expected) = plain_handshake(&reply).unwrap();
        let fixed = || acceptor(server_config());
        let chooser = || {
            Acceptor::new(
                Arc::new(server_config()),
                CookiePolicy::Always(cookie_keys()),
            )
            .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
        };
        for make in [&fixed as &dyn Fn() -> Acceptor, &chooser] {
            for cuts in [
                vec![1],
                vec![2, 3, 4],
                vec![34, 35, 36],
                vec![700],
                vec![100, 900, 1300],
            ] {
                let mut a = make();
                let frags = fragments(5, 0, &body, &cuts);
                let total: usize = frags.iter().map(Vec::len).sum();
                let mut got = None;
                for (i, f) in frags.iter().enumerate() {
                    // and each one again
                    for _ in 0..2 {
                        if let (Accept::Reply(_), r) = accept(&mut a, now, f) {
                            assert!(got.is_none());
                            assert_eq!(i, frags.len() - 1);
                            got = Some(r);
                        }
                    }
                }
                let r = got.unwrap_or_else(|| panic!("{cuts:?}: no reply"));
                let (seq, _, _, hrr) = plain_handshake(&r).unwrap();
                assert_eq!(hrr, expected, "{cuts:?}");
                assert_eq!(seq, 5 + frags.len() as u64 - 1);
                assert!(r.len() <= 3 * total);
            }
        }
    }
}

#[test]
fn a_streamed_hello_is_small() {
    // what one pending streamed hello is charged, whatever its length:
    // with one configuration and a client offering SHA-256 suites only,
    // the hashes of SHA-384 are dropped once its suites are read
    let mut a = acceptor(server_config());
    let now = Instant::now();
    let body = valid_body(4000);
    let (r, _) = accept(&mut a, now, &fragment(0, 0, 4000, 0, &body[..1000]));
    assert!(matches!(r, Accept::Pending));
    let one = a.pending_bytes();
    eprintln!("a streamed hello is charged {one} bytes");
    assert!(one <= 2560, "{one}");
    // the same hello buffered: 4000 + ENTRY_OVERHEAD
    let mut b = buffered_acceptor(server_config());
    let _ = accept(&mut b, now, &fragment(0, 0, 4000, 0, &body[..1000]));
    assert_eq!(b.pending_bytes(), 4000 + ENTRY_OVERHEAD);
}

#[test]
fn junk_cannot_stay_in_the_streamed_pool() {
    // a streamed hello is checked as it comes: bytes the codec would
    // refuse drop it at once (and are not answered)
    let mut a = acceptor(server_config());
    let now = Instant::now();
    let (r, _) = accept(&mut a, now, &fragment(0, 0, 1500, 0, &[0x5a; 1000]));
    assert!(matches!(r, Accept::Drop(DropReason::Malformed)), "{r:?}");
    assert_eq!(a.pending_hellos(), 0);
    // a valid start, then junk
    let body = valid_body(1500);
    let (r, _) = accept(&mut a, now, &fragment(0, 0, 1500, 0, &body[..100]));
    assert!(matches!(r, Accept::Pending));
    let (r, _) = accept(&mut a, now, &fragment(1, 0, 1500, 100, &[0xff; 900]));
    assert!(matches!(r, Accept::Drop(DropReason::Malformed)), "{r:?}");
    assert_eq!(a.pending_hellos(), 0);
}

#[test]
fn under_when_needed_hellos_are_buffered() {
    // CookiePolicy::WhenNeeded may use ClientHello1's key share: its
    // fragments are buffered whole
    let a = Acceptor::with_config(server_config(), CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut p = Pair::with_acceptor(a, hybrid_client());
    let ch1 = p.client_output();
    p.deliver(ch1[0].clone());
    assert_eq!(p.acceptor.pending_hellos(), 1);
    assert_eq!(p.acceptor.pending_streamed_hellos(), 0);
    for d in &ch1[1..] {
        p.deliver(d.clone());
    }
    p.run();
    assert!(p.complete());
}

#[test]
fn a_client_hello2_goes_to_the_reserve() {
    // after the HelloRetryRequest the address is remembered: ClientHello2's
    // fragments are buffered whole, charged to the reserve
    let mut p = Pair::new(server_config(), hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.acceptor.recently_retried(p.now, &client_address()));
    p.server_to_client();
    let ch2 = p.client_output();
    assert!(ch2.len() >= 2);
    p.deliver(ch2[0].clone());
    assert_eq!(p.acceptor.pending_streamed_hellos(), 0);
    assert!(p.acceptor.pending_reserved_bytes() > 0);
    for d in &ch2[1..] {
        p.deliver(d.clone());
    }
    p.run();
    assert!(p.complete());
    assert_eq!(p.acceptor.pending_bytes(), 0);
}

#[test]
fn a_forgotten_client_hello2_is_recovered() {
    // ClientHello2 after the address was forgotten (here: the cache's
    // lifetime passed) is streamed as a ClientHello1, its key share is
    // gone; its valid cookie makes the pool remember the address, and the
    // client's retransmission completes the handshake
    let mut c = PoolConfig::default();
    c.tuning.hrr_cache_lifetime = Duration::from_secs(2);
    let a = acceptor(server_config()).with_pool_config(c).unwrap();
    let mut p = Pair::with_acceptor(a, hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    // ClientHello2 delayed past the cache's lifetime
    let ch2 = p.client_output();
    p.now += Duration::from_secs(3);
    assert!(!p.acceptor.recently_retried(p.now, &client_address()));
    for d in ch2 {
        p.deliver(d);
    }
    assert!(
        p.drops.contains(&DropReason::RetryBuffered),
        "{:?}",
        p.drops
    );
    assert!(p.conn.is_none());
    assert!(p.acceptor.recently_retried(p.now, &client_address()));
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
    // a forged cookie in a streamed ClientHello2 gets the alert of RFC
    // 9147 §5.1, as in a whole one
    let mut c = PoolConfig::default();
    c.tuning.hrr_cache_lifetime = Duration::from_millis(100);
    let a = acceptor(server_config()).with_pool_config(c).unwrap();
    let mut p = Pair::with_acceptor(a, hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    let mut hrr = p.server_output().remove(0);
    let n = hrr.len();
    // flip a bit of the cookie's tag
    hrr[n - 1] ^= 1;
    p.client.handle_datagram(p.now, &mut hrr);
    p.now += Duration::from_millis(200);
    for d in p.client_output() {
        p.deliver(d);
    }
    assert_eq!(p.replies.len(), 1);
    assert_eq!(
        plain_alert(&p.replies[0]),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
}

#[test]
fn ack_requests_ask_for_the_missing_fragment() {
    // PoolTuning::ack_requests: a hello in four fragments (MTU 400), the
    // second lost. The third arrives past the gap: the pool answers with
    // an ACK of the first, the client resends the rest at once (RFC 9147
    // §7.3), without waiting for its timer
    let mut c = PoolConfig::default();
    c.tuning.ack_requests = true;
    let a = acceptor(server_config()).with_pool_config(c).unwrap();
    let mut client = hybrid_client();
    client.mtu = 400;
    let mut p = Pair::with_acceptor(a, client);
    let ch1 = p.client_output();
    assert!(ch1.len() >= 4, "{}", ch1.len());
    let first_len = ch1[0].len();
    p.deliver(ch1[0].clone());
    p.deliver(ch1[2].clone());
    assert_eq!(p.acks.len(), 1);
    let ack = p.acks[0].clone();
    // within what the hello's datagrams brought
    assert!(ack.len() <= first_len);
    let recs = plain_records(&ack);
    assert_eq!(recs[0].0, ContentType::ACK);
    let parsed = <dtls13_codec::Ack as Decode>::decode_exact(&recs[0].3).unwrap();
    let acked: Vec<u64> = parsed
        .record_numbers
        .iter()
        .map(|r| r.sequence_number)
        .collect();
    assert_eq!(acked, [0]);
    // more past the gap at the same point: no second ACK
    p.deliver(ch1[3].clone());
    assert_eq!(p.acks.len(), 1);
    // the client gets the ACK and resends what is not acknowledged
    p.server_to_client();
    let resent = p.client_output();
    assert!(!resent.is_empty());
    assert!(resent.len() < ch1.len());
    for d in resent {
        p.deliver(d);
    }
    assert_eq!(p.replies.len(), 1, "the hello is whole without a timer");
    p.run();
    assert!(p.complete());
}

#[test]
fn ack_requests_stay_within_the_budget() {
    // a forger who sends a small valid start and then fragments past it
    // gets one ACK per position at most, and never more ACK bytes than its
    // in-order datagrams brought
    let mut c = PoolConfig::default();
    c.tuning.ack_requests = true;
    let mut a = acceptor(server_config()).with_pool_config(c).unwrap();
    let now = Instant::now();
    let body = valid_body(2000);
    let mut sent = 0;
    let mut acked = 0;
    let mut out = vec![0u8; 4096];
    let mut seq = 0;
    for start in [0usize, 60, 120] {
        let d = fragment(seq, 0, 2000, start, &body[start..start + 60]);
        seq += 1;
        sent += d.len();
        let _ = a.accept(now, &client_address(), &d, &mut out);
        for k in 0..20 {
            let off = 1000 + k * 10;
            let d = fragment(seq, 0, 2000, off, &body[off..off + 5]);
            seq += 1;
            if let Accept::PendingAck(n) = a.accept(now, &client_address(), &d, &mut out) {
                acked += n;
            }
        }
    }
    assert!(acked > 0);
    assert!(acked <= sent, "{acked} > {sent}");
}

#[test]
fn a_flood_of_streamed_claims_between_the_fragments_of_a_hello() {
    // the probes of M10 against the defaults: one-byte claims of 8 KiB,
    // nearly complete short claims, valid starts of every length (a
    // ladder), from spoofed addresses or the ports of one host, between
    // the two fragments of a genuine hello
    let mut out = vec![0u8; 4096];
    let one_byte = fragment(0, 0, 8192, 0, &[0xfe]);
    let short = valid_body(256);
    let ladder: Vec<Vec<u8>> = (0..400)
        .map(|i| {
            let len = 300 + 3 * i;
            fragment(0, 0, len, 0, &valid_body(len)[..len - 1])
        })
        .collect();
    let floods: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("one byte of 8 KiB", vec![one_byte; 20_000]),
        (
            "255 of 256",
            vec![fragment(0, 0, 256, 0, &short[..255]); 5000],
        ),
        ("ladder", ladder),
    ];
    for (name, flood) in floods {
        let mut p = Pair::new(server_config(), hybrid_client());
        let ch1 = p.client_output();
        let now = p.now;
        p.deliver(ch1[0].clone());
        for (i, d) in flood.iter().enumerate() {
            let _ = p.acceptor.accept(now, &port(i as u32), d, &mut out);
            assert!(p.acceptor.pending_bytes() <= p.acceptor.pool_config().max_bytes);
        }
        for x in &ch1[1..] {
            p.deliver(x.clone());
        }
        assert_eq!(
            p.replies.len(),
            1,
            "{name}: the genuine hello was pushed out"
        );
        p.run();
        assert!(p.complete(), "{name}");
    }
}

#[test]
fn a_spoofed_flood_does_not_take_the_reserve() {
    // floods of streamed hellos (valid starts, outranking anything) and of
    // buffered junk from addresses never sent a HelloRetryRequest fill the
    // general part of the pool; a ClientHello2 still gets the reserve
    let mut p = Pair::new(server_config(), hybrid_client());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    let now = p.now;
    let mut out = vec![0u8; 4096];
    let body = valid_body(3000);
    for i in 0..5000u32 {
        let d = fragment(0, 0, 3000, 0, &body[..2900]);
        let _ = p.acceptor.accept(now, &spoofed(i), &d, &mut out);
    }
    assert_eq!(p.acceptor.pending_reserved_bytes(), 0);
    assert!(
        p.acceptor.pending_hellos() > 400,
        "{}",
        p.acceptor.pending_hellos()
    );
    let ch2 = p.client_output();
    for d in ch2 {
        p.deliver(d);
    }
    p.run();
    assert!(p.complete());
}

/// Fills the general part of the pool with streamed hellos that start
/// with `bytes` valid bytes, from spoofed addresses from `from` on, until
/// one is refused: (hellos, bytes sent).
fn fill_streamed(p: &mut Pair, bytes: usize, from: u32) -> (usize, usize) {
    let mut out = vec![0u8; 4096];
    let len = (bytes + 200).max(1500);
    let body = valid_body(len);
    let d = fragment(0, 0, len, 0, &body[..bytes]);
    let (mut n, mut sent) = (0, 0);
    for i in from..from + 100_000 {
        let before = p.acceptor.pending_hellos();
        let _ = p.acceptor.accept(p.now, &spoofed(i), &d, &mut out);
        if p.acceptor.pending_hellos() == before {
            break;
        }
        n += 1;
        sent += d.len();
    }
    (n, sent)
}

/// What one streamed hello is charged (one configuration).
fn streamed_charge() -> usize {
    let mut a = acceptor(server_config());
    let body = valid_body(2000);
    let _ = accept(
        &mut a,
        Instant::now(),
        &fragment(0, 0, 2000, 0, &body[..600]),
    );
    a.pending_bytes()
}

/// The genuine first fragment's body bytes and the hello's length.
fn first_fragment(d: &[u8]) -> (usize, usize) {
    let recs = plain_records(d);
    let f = dtls13_codec::handshake_fragments(&recs[0].3)
        .next()
        .unwrap()
        .unwrap();
    (f.fragment.len(), f.length as usize)
}

#[test]
fn what_it_costs_now() {
    // the honest limits of the defaults (docs/DESIGN.md §7, "As
    // implemented (streaming)"): forgeries just above what the genuine
    // hello's first fragment scores, renewed every stale_after (2 s)
    let stale = dtls13_handshake::STALE_AFTER.as_secs_f64();
    let mbit = |bytes: f64| bytes * 8.0 / stale / 1e6;
    let charge = streamed_charge();
    eprintln!("a streamed hello is charged {charge} bytes");
    // ClientHello1: every streamed hello is charged the same, so a forgery
    // outranks the genuine first fragment with one byte more
    let mut p = Pair::new(server_config(), hybrid_client());
    let start = p.now;
    let ch1 = p.client_output();
    let (g, _) = first_fragment(&ch1[0]);
    let (hellos, sent) = fill_streamed(&mut p, g + 1, 0);
    eprintln!(
        "ClientHello1 (test client, MTU 1200, {g} bytes first): {hellos} hellos, {sent} bytes: \
         {:.2} Mbit/s",
        mbit(sent as f64)
    );
    assert!(hellos > 400, "{hellos}");
    p.deliver(ch1[0].clone());
    assert!(p.drops.contains(&DropReason::Fragmented));
    p.now = start + dtls13_handshake::STALE_AFTER;
    for x in ch1 {
        p.deliver(x);
    }
    assert_eq!(p.replies.len(), 1);
    // OpenSSL's at MTU 1500 (1447 bytes first, datagrams 25 bytes more)
    let openssl = hellos as f64 * (1448.0 + 25.0);
    eprintln!(
        "ClientHello1 (OpenSSL, MTU 1500, 1447 bytes first): {:.2} Mbit/s",
        mbit(openssl)
    );
    // ClientHello2: the reserve, then the general part above its score
    let mut p = Pair::new(server_config(), hybrid_client());
    let start = p.now;
    let mut out = vec![0u8; 4096];
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    let ch2 = p.client_output();
    let (f, l) = first_fragment(&ch2[0]);
    let s2 = f as f64 / (l + ENTRY_OVERHEAD) as f64;
    // remembered addresses: ClientHello1s whose ClientHello2 would be
    // 1000 bytes or more (the table remembers no smaller ones)
    let mut c = ClientConfig::new();
    c.mtu = 16000;
    c.extra_extensions = vec![(21, vec![0; 900])];
    let small = client_hello1(c).1;
    // a buffered forgery outranking it: a claim of `claim` bytes, all but
    // one sent
    let claim = ((2048.0 * s2 + 1.0) / (1.0 - s2)).ceil() as usize + 2;
    let junk = vec![0x33u8; claim];
    let frag = fragment(0, 1, claim, 0, &junk[..claim - 1]);
    let (mut ch1_bytes, mut frag_bytes, mut i) = (0, 0, 0u32);
    let reserve = p.acceptor.pool_config().effective_reserved_bytes();
    while p.acceptor.pending_reserved_bytes() + claim + ENTRY_OVERHEAD <= reserve {
        let r = p.acceptor.accept(p.now, &spoofed(i), &small, &mut out);
        assert!(matches!(r, Accept::Reply(_)), "{r:?}");
        ch1_bytes += small.len();
        let r = p.acceptor.accept(p.now, &spoofed(i), &frag, &mut out);
        assert!(matches!(r, Accept::Pending), "{r:?}");
        frag_bytes += frag.len();
        i += 1;
    }
    let reserve_rate = mbit(frag_bytes as f64) + ch1_bytes as f64 * 8.0 / 30.0 / 1e6;
    // streamed forgeries above the ClientHello2's score
    let need = (s2 * charge as f64).ceil() as usize + 1;
    let (hellos, general) = fill_streamed(&mut p, need, 1_000_000);
    eprintln!(
        "ClientHello2 ({f} of {l} bytes first, {s2:.2} per byte charged): the reserve {i} \
         hellos, {reserve_rate:.2} Mbit/s; the general part {hellos} hellos of {need} bytes, \
         {:.2} Mbit/s; both {:.2} Mbit/s",
        mbit(general as f64),
        reserve_rate + mbit(general as f64)
    );
    p.deliver(ch2[0].clone());
    assert!(p.drops.contains(&DropReason::Fragmented));
    p.now = start + dtls13_handshake::STALE_AFTER;
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
}

/// Chooses the configuration only for clients that offer `target-protocol`
/// (routing by ALPN).
#[derive(Debug)]
struct ByAlpn(Arc<dtls13_handshake::ServerConfig>);

impl dtls13_handshake::ChooseConfig for ByAlpn {
    fn choose(
        &self,
        hello: &dtls13_cert::ClientHelloInfo<'_>,
    ) -> Option<Arc<dtls13_handshake::ServerConfig>> {
        hello
            .alpn
            .iter()
            .any(|p| *p == b"target-protocol")
            .then(|| Arc::clone(&self.0))
    }
}

#[test]
fn a_chooser_never_sees_a_cut_name_list() {
    // the re-review's probe: a ChooseConfig that routes by ALPN, and a
    // client that lists `target-protocol` after 30 others (more than the
    // 256 bytes kept). The skeleton would not show it, and the chooser
    // would refuse every transmission; the hello is answered after its
    // retransmission instead, buffered whole
    let config = Arc::new(
        server_builder("server-p256")
            .with_alpn_protocols(vec![b"target-protocol".to_vec()])
            .build()
            .unwrap(),
    );
    let mut c = ClientConfig::new();
    c.groups = vec![NamedGroup::X25519_MLKEM768, NamedGroup::X25519];
    c.key_shares = vec![NamedGroup::X25519_MLKEM768];
    c.alpn = (0..30)
        .map(|i| format!("other-protocol-{i:02}").into_bytes())
        .chain([b"target-protocol".to_vec()])
        .collect();
    let a = Acceptor::new(
        Arc::new(ByAlpn(config)),
        CookiePolicy::Always(cookie_keys()),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut p = Pair::with_acceptor(a, c);
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(!p.drops.contains(&DropReason::NoConfig), "{:?}", p.drops);
    assert!(
        p.drops.contains(&DropReason::RetryBuffered),
        "{:?}",
        p.drops
    );
    assert!(p.acceptor.recently_retried(p.now, &client_address()));
    p.advance(Duration::from_secs(1));
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().alpn(), Some(&b"target-protocol"[..]));
}

#[test]
fn an_overlapping_fragment_is_not_taken() {
    // a fragment that starts within the bytes taken (not a range seen) and
    // goes past them cannot be checked: it is not taken, so a forger needs
    // the exact boundary. The client's own next fragment completes the
    // hello
    let body = hello_body(hybrid_client());
    let expected = whole_reply(&body);
    let frags = fragments(1, 0, &body, &[1100]);
    let mut a = acceptor(server_config());
    let now = Instant::now();
    let _ = accept(&mut a, now, &frags[0]);
    let forged = vec![0x41u8; body.len() - 1099];
    let (r, _) = accept(&mut a, now, &fragment(9, 0, body.len(), 1099, &forged));
    assert!(matches!(r, Accept::Pending), "{r:?}");
    let (r, reply) = accept(&mut a, now, &frags[1]);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert_eq!(plain_handshake(&reply).unwrap().3, expected);
}
