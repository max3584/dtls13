# dtls13

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/max3584/dtls13/badge)](https://scorecard.dev/viewer/?uri=github.com/max3584/dtls13)

A DTLS implementation in Rust, written from the specifications: DTLS 1.3
([RFC 9147]) first, DTLS 1.2 ([RFC 6347]) for compatibility, and the hybrid
post-quantum key exchange X25519MLKEM768 ([RFC 10024], formerly
draft-ietf-tls-ecdhe-mlkem) on top of DTLS 1.3.

**Status: in development. The wire codec, the crypto provider traits with
the aws-lc-rs provider (`dtls13::crypto`), key derivation, the record layer,
handshake fragmentation, flights and retransmission, stateless cookies
(`dtls13::cookie`), certificates (`dtls13::cert`), a DTLS 1.3 and
DTLS 1.2 server (`dtls13::server`: the stateless acceptor and the server
connection, X25519MLKEM768 first by default, tested with the network
simulator `dtls13-sim`) and an echo example exist
so far. The server interoperates with OpenSSL 4.1's `s_client -dtls1_3`
and `-dtls1_2`, dimpl 0.9, webrtc-rs `dtls` 0.17, wolfSSL 5.9's example
client and pion/dtls v4's client (checked in CI,
`.github/workflows/interop.yml`). The client (feature `client`, DTLS 1.3
and 1.2) interoperates with OpenSSL 4.1's `s_server`, dimpl 0.9's servers,
webrtc-rs `dtls` 0.17's server, wolfSSL 5.9's example server and
pion/dtls v4's server.**

## Try it: the echo server

`crates/dtls13/examples/echo_server.rs` is a complete server on a plain
`std::net::UdpSocket`: it answers every client with a stateless
HelloRetryRequest cookie, keeps one connection per address, and sends every
application datagram back. It takes the server's certificate chain and key
(PEM or DER; ECDSA P-256 or P-384, or Ed25519):

```sh
cargo run -p dtls13 --example echo_server -- cert.pem key.pem --listen 127.0.0.1:4433
```

With `--client-ca root.pem` it asks for a client certificate issued under
that root (`--require-client-cert` makes it mandatory); `--mtu N` sets the
largest datagram it sends; `--max-connections N` (1000) caps the table and
`--idle-timeout SECONDS` (300, 0 for none) ends connections that went
quiet. Any DTLS 1.3 client can talk to it, for example
OpenSSL 4.1 or later:

```sh
openssl s_client -dtls1_3 -connect 127.0.0.1:4433
```

Type a line and it comes back. The test certificates in
`crates/dtls13/tests/cert/fixtures/` work for a quick try (DER):

```sh
cargo run -p dtls13 --example echo_server -- \
    crates/dtls13/tests/cert/fixtures/server-p256.der \
    crates/dtls13/tests/cert/fixtures/server-p256.key.der
```

## Why

Rust has no DTLS implementation that a server can use with DTLS 1.3 and hybrid
ML-KEM key exchange today. The specifications are ready: DTLS 1.3 is an RFC,
and DTLS 1.3 shares its key exchange groups with TLS 1.3. The Rust
implementations are behind.

| Implementation | Gap |
|---|---|
| webrtc-rs `dtls` 0.17 | DTLS 1.2 only, maintenance only; no stateless HelloVerifyRequest |
| webrtc-rs `rtc-dtls` 0.21 | DTLS 1.2 only |
| `dimpl` 0.9 | DTLS 1.3, but no Ed25519 and no ML-KEM |
| OpenSSL / BoringSSL bindings | C libraries, hard to build statically for many targets |
| wolfSSL | GPLv3 |

This project is driven by [rproxy-api], which terminates DTLS for UDP
forwarding rules, but the crates are meant to be usable on their own.

## Principles

- **No home-made cryptography.** AEAD, ECDHE, ECDSA, Ed25519 and ML-KEM come
  from a vetted provider ([aws-lc-rs]). This project implements the protocol
  around them.
- **Small modules.** Each part of the protocol is its own module with its own
  tests, so it can be read, reviewed, fuzzed and changed alone.
- **Sans-I/O.** No sockets, no clock, no async runtime. You feed datagrams
  and time in, and poll datagrams and events out.
- **Server first.** Server-side DTLS 1.3 comes first, then DTLS 1.2, then the
  client side.
- **Tested against others.** Every part has the RFC test vectors where they
  exist ([RFC 8448] and others), fuzz targets, and unit tests. CI checks
  interoperability with independent implementations.

## The crate

`dtls13` is one crate, meant to be an ordinary dependency for any project and
published on crates.io (from 0.1.0). Its public API is what
an application of a sans-I/O DTLS library needs; the layers under the
handshake (the record layer, fragmentation and retransmission, the key
schedule, the encoding of handshake messages) are internal. Cargo features
choose the handshake (`server`, `client`, `dtls12`, `mlkem`) and the
defaults (`aws-lc-rs`, `webpki`).

| Module | Scope |
|---|---|
| `dtls13::server` | The sans-I/O server: the stateless acceptor and the server connection (feature `server`) |
| `dtls13::client` | The sans-I/O client (feature `client`) |
| `dtls13::crypto` | The crypto provider traits, with aws-lc-rs as the default provider |
| `dtls13::cert` | Certificates, the certificate resolvers and verifiers, with webpki verifiers |
| `dtls13::cookie` | The keys of the stateless cookies (HelloVerifyRequest in 1.2, HelloRetryRequest in 1.3) |
| `dtls13::codec` | The code points and wire types the rest of the API names (versions, cipher suites, groups, signature schemes, alerts) |
| `dtls13::record` | The record layer's settings and errors |
| `dtls13::fragment` | The retransmission timer's settings and the reassembly limits |

The feature `unstable-internals` exposes the internals for this
repository's tests and fuzz targets; it is not part of the stable API
(docs/DESIGN.md §3.13).

The workspace has one more crate, `dtls13-sim`, which is not published: a
deterministic network simulator for testing sans-I/O endpoints (loss,
duplication, reordering, MTU changes, forgeries), used by the tests.

The library has no async runtime dependency; the crypto provider and the
certificate verifier are traits that can be replaced.

The design (module boundaries, APIs, the RFC section each part covers, the
security rules and the test plan) is in [docs/DESIGN.md](docs/DESIGN.md).
How to contribute, including which implementations may be read, is in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Assurance

There has been **no third-party security audit**. What there is:

- unit and integration tests for each module, with the RFC test vectors
  where they exist, property tests, and negative tests (malformed,
  reordered, lost, duplicated and forged input);
- handshakes over the deterministic network simulator `dtls13-sim` (loss,
  duplication, reordering, MTU changes);
- fuzzing: a short run of every fuzz target on each pull request and a
  long weekly run (`.github/workflows/fuzz.yml`, `fuzz-long.yml`);
- line coverage per module with thresholds that fail CI (`coverage` job,
  [docs/DESIGN.md §9.7](docs/DESIGN.md#97-coverage));
- static analysis with CodeQL on every pull request and weekly
  (`.github/workflows/codeql.yml`), and dependency updates by Dependabot;
- interoperability in CI with independent implementations, in both
  directions and both versions: OpenSSL 4.1, wolfSSL 5.9 (run as a
  black-box peer only), pion/dtls v4, dimpl and webrtc-rs `dtls`
  ([interop/README.md](interop/README.md)).

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Getting it, feedback and contributing

Add it with `cargo add dtls13` ([crates.io](https://crates.io/crates/dtls13);
API documentation on [docs.rs](https://docs.rs/dtls13)). Report bugs and
request features in [GitHub Issues](https://github.com/max3584/dtls13/issues);
questions and ideas go to
[Discussions](https://github.com/max3584/dtls13/discussions). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md). How to
contribute is in [CONTRIBUTING.md](CONTRIBUTING.md).

## References and licensing

This project is MIT-licensed. When other implementations are used as
references, only ones under licenses compatible with MIT are read: OpenSSL
(Apache-2.0), BoringSSL (ISC/OpenSSL), pion/dtls (MIT), rustls
(Apache-2.0/MIT/ISC), dimpl (MIT/Apache-2.0) and webrtc-rs `dtls` / `rtc-dtls`
(MIT/Apache-2.0). GPL-licensed implementations
such as wolfSSL are not read. They may be run as interoperability peers in CI.

## License

MIT. See [LICENSE](LICENSE).

[RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
[RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
[RFC 8448]: https://www.rfc-editor.org/rfc/rfc8448
[RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024
[aws-lc-rs]: https://github.com/aws/aws-lc-rs
[rproxy-api]: https://github.com/max3584/rproxy-api
