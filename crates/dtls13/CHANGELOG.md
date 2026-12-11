# Changelog

All notable changes to `dtls13` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- (M13) The `client` feature (off by default): `dtls13::client` with
  `ClientConfig`, `ClientConnection`, the server certificate verifiers
  (`WebPkiServerVerifier` with `webpki`, `danger::AcceptAnyServerCert`)
  and `ServerName`; `Error` and `Event` at the root with `server` or
  `client`. The example `echo_client`. With `dtls12` too, the client
  speaks DTLS 1.2 to a server that has only that (it offers both).
- "Admission before the expensive part" in the crate documentation:
  `Acceptor::validate`, admission, `ValidatedHello::build`. The echo
  example admits (its connection cap) before it builds a connection.

- `server::MAX_RECORD_LEN`; the crate example and the echo example send
  application data records of any length up to 2^14 bytes (the MTU no
  longer limits them).

- The echo example's `--pool-bytes`, `--pool-streaming on|off` and
  `--pool-lifetime` (the three settings of the pending ClientHello pool),
  and it sends the pool's ACKs (`Accept::PendingAck`).

- The `dtls12` feature (default): the DTLS 1.2 server (RFC 6347) in
  `dtls13::server`, the HelloVerifyRequest cookie exchange and the DTLS
  1.2 state machine behind the same `ServerConnection`.

- The default feature `mlkem`: X25519MLKEM768 (RFC 10024) first in the
  server's default groups. The echo example handles `Accept::Pending`
  (fragments of a ClientHello in the acceptor's pool).

- `dtls13::codec`, a re-export of `dtls13-codec`.
- `dtls13::crypto`, a re-export of `dtls13-crypto`, and the default feature
  `aws-lc-rs` that builds its aws-lc-rs provider.
- `dtls13::keys`, a re-export of `dtls13-keys`.
- `dtls13::record`, a re-export of `dtls13-record`.
- `dtls13::fragment`, a re-export of `dtls13-fragment`.
- `dtls13::cookie`, a re-export of `dtls13-cookie`.
- `dtls13::cert`, a re-export of `dtls13-cert`, and the default feature
  `webpki` that builds its rustls-webpki client certificate verifier.
- `dtls13::server` behind the default feature `server`: the DTLS 1.3
  server of `dtls13-handshake` (`Acceptor`, `Route`, `ServerConfig`,
  `ServerConnection`, `Event`, ...) with the cookie and certificate types a
  server needs; `Error`, `Event` and `ServerConfig` also at the root. The
  `aws-lc-rs` feature also gives it `ServerConfig::builder`. (Before M9
  the server was re-exported as `dtls13::handshake`.)
- The crate documentation: a complete server, the routing rules (RFC 9147
  §5.11), the features.
- `examples/echo_server.rs`: an echo server on `std::net::UdpSocket` with
  PEM or DER keys, optional client certificates, a connection cap and an
  idle timeout; a failed send drops that peer only.
