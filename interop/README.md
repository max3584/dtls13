# Interop tests against Rust DTLS peers

The dtls13 server (the `dtls13` crate, default features) against the DTLS 1.2
clients of two Rust implementations (docs/DESIGN.md §9.5, "As done in
M11"), and the dtls13 client (M13) against their servers: dimpl's DTLS
1.3, DTLS 1.2 and either-version servers and webrtc-rs's DTLS 1.2 server
(§9.5, "As done in M13"). OpenSSL's cases are in
`crates/dtls13/tests/handshake/openssl.rs` and `openssl_client.rs`;
wolfSSL's and pion/dtls's, run as processes, are described at the end
(M14).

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
- **webrtc-rs 0.17.3 and 0.17.4 misparse a record that holds a partial handshake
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
    cargo test -p dtls13 --features client,unstable-internals --test handshake_pion -- --ignored
```

The cases (`handshake_pion`, 34 tests): pion's client against our
server in DTLS 1.3 (its defaults, where the cookie HelloRetryRequest
asks for X25519MLKEM768 and pion's ClientHello2 comes in two fragments;
the hybrid group alone; X25519, P-256, P-384; the three suites; P-256 and
P-384 server keys; P-256 client certificates; a KeyUpdate of each side;
both versions offered) and in DTLS 1.2 (the HelloVerifyRequest, P-384,
the AES-256-GCM and ChaCha20-Poly1305 suites, P-256 and Ed25519 client
certificates, pion with both versions against a DTLS
1.2-only server); our client against pion's server in DTLS 1.3 (both
defaults, X25519MLKEM768 with our ClientHello in two fragments; X25519,
P-256 and P-384; the suites; P-384 with its intermediate and Ed25519
server keys; a P-256 client certificate; a KeyUpdate of each side) and
DTLS 1.2 (our client with DTLS 1.2 only and with both versions, pion
with both versions, P-384 and Ed25519 keys, ChaCha20-Poly1305, a client
certificate).

What pion does differently:

- **pion/dtls v4.0.3 refuses every certificate signed with Ed25519**
  ("certificate uses a signature algorithm that is not allowed"), as a
  client (our Ed25519 server key, DTLS 1.3 and 1.2) and as a server (our
  Ed25519 client certificate). `signaturehash.FromCertificate`
  (`pkg/crypto/signaturehash/signaturehash.go`) maps
  `x509.PureEd25519` to `{hash.None, signature.Ed25519}`, but the
  default list it is compared with in
  `ValidateCertificateSignatureAlgorithms`
  (`internal/handshakecrypto/crypto.go`), `signaturehash.Algorithms()`,
  has `{hash.Ed25519, signature.Ed25519}`, so a chain with an
  Ed25519-signed certificate never matches. Those cases are left out
  (comments in `pion.rs`); pion's Ed25519 certificates are accepted by
  our side. Not reported upstream.
- pion's DTLS 1.3 server always sends a HelloRetryRequest with a cookie,
  and asks for the share of another group in the same one.
- In DTLS 1.2 pion signs its ServerKeyExchange with SHA-256 whatever the
  curve of its key (ecdsa_secp256r1_sha256 with the P-384 key), which
  DTLS 1.2 allows.

## wolfSSL 5.9.4 (GPL-3.0): a black box

wolfSSL is GPL-3.0 and this project is MIT: **its source code is never
read**, by people or tools working on this project. It is only built and
run as a peer. Everything here comes from `./configure --help`, the
wolfSSL manual (chapter 3, the example client and server), the example
programs' `--help`, and what they do on the wire.

The job `wolfssl` downloads the GitHub archive of the tag
`v5.9.4-stable` (pinned by SHA-256; the signature
`wolfssl-5.9.4-stable.tar.gz.asc` of the release, by wolfSSL's key
`A2A48E7BCB96C5BECB987314EBC80E415CA29677`, verifies on it), builds it in
an Alpine container (`build-base autoconf automake libtool`,
`./autogen.sh`, then `./configure --enable-option-checking=fatal
--enable-dtls --enable-dtls13 --enable-dtls-frag-ch --enable-curve25519
--enable-ed25519 --enable-mlkem --enable-static --disable-shared` and
`make LDFLAGS=-all-static` for the two example programs, so that they run
on the runner), caches the programs with the release's `certs/`, and
runs

```sh
WOLFSSL_ROOT=~/wolfssl-5.9.4 \
WOLFSSL_CLIENT=~/wolfssl-5.9.4/bin/client \
WOLFSSL_SERVER=~/wolfssl-5.9.4/bin/server \
    cargo test -p dtls13 --features client,unstable-internals --test handshake_wolfssl -- --ignored
```

The options used: `-u` (DTLS) with `-v 4` (DTLS 1.3) or `-v 3` (DTLS
1.2), `-h`/`-p`, `-c`/`-k` (certificate chain and key, PEM), `-A` (the
trust anchors), `-x` (no client certificate) and `-d` (no client
certificate check), `--pqc X25519MLKEM768` (the hybrid key share only),
`-I` (client) and `-U` (server): a KeyUpdate before sending data. The
client sends `hello wolfssl!` and prints the answer; the server prints
the client's message and answers `I hear you fa shizzle!`.

The cases (`handshake_wolfssl`, 33 tests): wolfSSL's client against our
server in DTLS 1.3 (its defaults, where our cookie HelloRetryRequest asks
for X25519MLKEM768 and its ClientHello2 comes in fragments; `--pqc`;
our server limited to X25519 or P-256; P-384 and Ed25519 server keys;
P-256 and Ed25519 client certificates; `-I`; a KeyUpdate of our server)
and in DTLS 1.2 (the HelloVerifyRequest, P-256, P-384 and Ed25519 keys,
client certificates); our client against wolfSSL's server in DTLS 1.3
(X25519MLKEM768 with our ClientHello in one datagram, and through a
HelloRetryRequest with our ClientHello2 in fragments; X25519 and P-256;
the three suites; P-384 and Ed25519 keys; P-256 and Ed25519 client
certificates; `-U`; our KeyUpdate) and DTLS 1.2 (DTLS 1.2 only and both
versions, P-384 and Ed25519 keys, a client certificate). All pass.

What wolfSSL does differently:

- **wolfSSL 5.9.4's server never answers a first ClientHello that comes
  in fragments**, in DTLS 1.3 (with its cookie exchange or without it,
  `-J n`) and in DTLS 1.2. Our client's default ClientHello (both
  versions, an X25519MLKEM768 and an X25519 share: 1381 bytes) goes in
  two records of 1166 and 215 bytes at our default MTU of 1200; the
  server stays silent through every retransmission, and answers the
  same hello at once when it comes in one datagram (an MTU of 1472).
  OpenSSL 4.1.1's s_client, whose first ClientHello with the hybrid
  share is 1435 bytes, gets an answer on the loopback; wolfSSL's own
  client sends a 160-byte first ClientHello (no key share) and fragments
  only its second one, after the cookie, which the server reassembles
  (seen in packet captures of a CI run). So against wolfSSL's server our
  client runs with an MTU of 1472 (a 1500-byte path), and the hybrid
  group is also tested through a HelloRetryRequest, where our second
  ClientHello is fragmented at 1200 bytes and taken. The case of the
  default client at its default MTU is left out (a comment in
  `wolfssl.rs`). Not reported upstream.
- In the same captures OpenSSL's s_client with `-mtu 1500` (its second
  ClientHello in a 1471-byte and a 103-byte datagram) got no answer
  either; that is not a case of ours.
- wolfSSL's server prefers AES-256-GCM, in DTLS 1.3 and 1.2; in DTLS 1.2
  it signs with SHA-256 whatever the curve of its key.
- Our client asks for a KeyUpdate only once its final flight is
  acknowledged (RFC 9147 §8); right after the handshake it says
  `KeyUpdateInProgress`, so the tests try again (`key_update_soon`).
