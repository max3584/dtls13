# dtls13

A DTLS implementation in Rust, written from the specifications: DTLS 1.3
([RFC 9147]) first, DTLS 1.2 ([RFC 6347]) for compatibility, and the hybrid
post-quantum key exchange X25519MLKEM768 ([draft-ietf-tls-ecdhe-mlkem]) on top
of DTLS 1.3.

**Status: design phase. Nothing here is usable yet.**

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
- **Small crates.** Each part of the protocol is its own crate with its own
  tests, so it can be read, reviewed, fuzzed and changed alone.
- **Sans-I/O.** No sockets, no clock, no async runtime. You feed datagrams
  and time in, and poll datagrams and events out.
- **Server first.** Server-side DTLS 1.3 comes first, then DTLS 1.2, then the
  client side.
- **Tested against others.** Every part has the RFC test vectors where they
  exist ([RFC 8448] and others), fuzz targets, and unit tests. CI checks
  interoperability with independent implementations.

## Planned crates

| Crate | Scope |
|---|---|
| `dtls-codec` | Encoding and decoding of records and handshake messages (pure functions) |
| `dtls-record` | Record layer: protection, epochs, the replay window |
| `dtls-fragment` | Handshake message fragmentation, reassembly and retransmission |
| `dtls-cookie` | Stateless cookies (HelloVerifyRequest in 1.2, HelloRetryRequest in 1.3) |
| `dtls-keys` | Key derivation: the DTLS 1.2 PRF and the DTLS 1.3 key schedule |
| `dtls-handshake` | The sans-I/O handshake state machine |

The design document (crate boundaries, APIs, the RFC section each part covers,
and the test plan) comes next.

## References and licensing

This project is MIT-licensed. When other implementations are used as
references, only ones under licenses compatible with MIT are read: OpenSSL
(Apache-2.0), BoringSSL (ISC/OpenSSL), pion/dtls (MIT), rustls
(Apache-2.0/MIT/ISC) and dimpl (MIT/Apache-2.0). GPL-licensed implementations
such as wolfSSL are not read. They may be run as interoperability peers in CI.

## License

MIT. See [LICENSE](LICENSE).

[RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
[RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
[RFC 8448]: https://www.rfc-editor.org/rfc/rfc8448
[draft-ietf-tls-ecdhe-mlkem]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
[aws-lc-rs]: https://github.com/aws/aws-lc-rs
[rproxy-api]: https://github.com/max3584/rproxy-api
