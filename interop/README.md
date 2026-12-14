# Interop tests against Rust DTLS peers

The dtls13 server (the `dtls13` crate, default features) against the DTLS 1.2
clients of two Rust implementations (docs/DESIGN.md §9.5, "As done in
M11"), and the dtls13 client (M13) against their servers: dimpl's DTLS
1.3, DTLS 1.2 and either-version servers and webrtc-rs's DTLS 1.2 server
(§9.5, "As done in M13"). OpenSSL's cases are in
`crates/dtls13/tests/handshake/openssl.rs` and `openssl_client.rs`.

This is a workspace of its own, excluded from the main one: dimpl 0.9
needs Rust 1.89, above the library's MSRV (1.88), and the peers'
dependencies (tokio, ring, rustls) should not reach the main workspace's
MSRV job or its cargo-deny check. The `rust-peers` job of
`.github/workflows/interop.yml` runs it:

```sh
cd interop
cargo test --locked
```

| Test | Peer | How |
|---|---|---|
| `tests/dimpl.rs` | dimpl 0.9 (MIT OR Apache-2.0), DTLS 1.2 and its dual-version mode | sans-I/O, in memory on a virtual clock (`src/dimpl_peer.rs`) |
| `tests/webrtc.rs` | webrtc-rs `dtls` 0.17 (MIT OR Apache-2.0), the client rproxy-api's DTLS code uses | over UDP on the loopback, the server in its own thread (`src/udp.rs`, `src/webrtc_peer.rs`) |
| `tests/dimpl_server.rs` | dimpl 0.9's DTLS 1.3 server against our client (M13) | in memory on a virtual clock (`src/dimpl_server.rs`) |
| `tests/dimpl_server12.rs` | dimpl 0.9's DTLS 1.2 server (`Dtls::new_12`) and either-version server (`new_auto`) against our client (M13) | as above |
| `tests/webrtc_server.rs` | webrtc-rs `dtls` 0.17 as the DTLS 1.2 server against our client (M13) | over UDP on the loopback, the server in a tokio task (`src/webrtc_server.rs`) |

Each case runs the cookie exchange, the handshake, data both ways and
close_notify, and checks what was negotiated on both sides (suite, group,
version, the downgrade sentinel, the client's certificate, the DTLS-SRTP
exporter where the peer has one). `src/lib.rs` is the server side and the
networks (chosen and seeded random loss).

## What the peers do differently

- dimpl verifies ECDSA P-256 and P-384 signatures only: against the
  Ed25519 key it is refused cleanly. It exports keying material only as
  DTLS-SRTP keys after a negotiated use_srtp, which the server does not
  negotiate.
- webrtc-rs has no AES-256-GCM among our suites and always sends
  supported_groups P-256, X25519, P-384, also in its DTLS 1.2
  ServerHello, where it is not defined (RFC 8422 §5.2): our client
  ignores it there (found by `tests/webrtc_server.rs`).
- dimpl's server sends application data right after its last flight;
  our DTLS 1.2 client drops data that comes before the server's
  Finished, so when that flight is lost the greeting is lost too: the
  harness sends it again on the client's first data.
- Both write one application data record per call whatever their MTU
  (which only shapes their handshake flights), as the server does, so
  records of up to 2^14 bytes go both ways (`large_records*`). webrtc-rs
  reads each datagram into an 8192-byte buffer (`INBOUND_BUFFER_SIZE`),
  so it loses records longer than that; the test waits only for the
  echoes that fit.
- **webrtc-rs 0.17.3 misparses a record that holds a partial handshake
  fragment followed by another fragment**: `FragmentBuffer::push`
  (`src/fragment_buffer/mod.rs`) ends each fragment at the handshake
  header plus the *message* length, not the fragment_length, so the
  partial fragment swallows the rest of the record. RFC 6347 §4.2.3
  allows several fragments per record. The server's DTLS 1.2 flights
  therefore end a record after each fragment that is not a whole message
  (`FlightConfig::partial_fragment_ends_record`, docs/DESIGN.md §3.8);
  without it, a fragmented flight 4 (a P-384 chain at the default MTU, or
  any small MTU) never completes with webrtc-rs. webrtc-rs/rtc's
  `rtc-dtls` fixed it (1cc463d5a4, 2026-11-29); the `dtls` 0.17 line
  (branch `v0.17.x`) still has it. Not reported upstream yet.

# Peers run as processes: wolfSSL and pion/dtls

Two more peers are run as programs, both ways and in both versions, by
the integration tests `crates/dtls13/tests/handshake/wolfssl.rs` and
`pion.rs` of the `dtls13` crate (ignored by default; the jobs `wolfssl`
and `pion` of `.github/workflows/interop.yml` run them). The harness
(`crates/dtls13/tests/handshake/common/peer.rs`) runs our server or our
client over UDP on the loopback and the peer as a process, and checks
the handshake, what was negotiated on both sides, the data echo and
close.

## pion/dtls v4 (MIT, Go)

`pion/` is a small Go program on pion/dtls v4.0.3 (`go.mod` and `go.sum`
pin it and its dependencies): a client or a server that echoes records
and prints what it negotiated. The job builds it in a `golang:alpine`
container without cgo (a static binary) and runs

```sh
(cd interop/pion && CGO_ENABLED=0 go build -o /tmp/pion-peer .)
PION_PEER=/tmp/pion-peer \
    cargo test -p dtls13 --features client --test handshake_pion -- --ignored
```
