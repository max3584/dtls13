# Changelog

All notable changes to `dtls13-cookie` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- `CookieKeys::mint_dtls13` and `verify_dtls13`: the `cookie` extension of
  a stateless HelloRetryRequest (RFC 9147 §5.1, RFC 8446 §4.2.2). It carries
  `HrrState`: the cipher suite, the `selected_group` of the
  HelloRetryRequest, `Hash(ClientHello1)` (for `ClientHello1Hash` and
  `Transcript::after_hello_retry` in dtls13-keys) and up to 64 bytes the
  server chooses; 58 to 140 bytes in all.
- `CookieKeys::mint_dtls12` and `verify_dtls12`: the 21-byte
  HelloVerifyRequest cookie, bound to the ClientHello's version, random,
  session_id, cipher_suites and compression_methods (RFC 6347 §4.2.1,
  `ClientHelloParams`).
- Every cookie is bound to the client's IP address and port
  (`ClientAddress`; IPv4-mapped IPv6 addresses are their IPv4 address, IPv6
  scope ids count, opaque bindings for other transports), carries the time
  it was issued (`UnixTime`, passed in by the caller) and the id of its key,
  and ends with a 16-byte HMAC-SHA256 tag compared with the provider's
  constant-time `ct_eq`. Cookies are accepted for 30 s and up to 5 s in the
  future by default (`CookieConfig`).
- `CookieKeys`: key rotation with acceptance of the previous key, by hand
  (`rotate`, `rotate_to`, `retire_previous`) or on a schedule derived from
  a shared seed (`with_schedule`, `refresh`: generations `g - 1`, `g` and
  `g + 1` of `unix_seconds / rotation_period`, cached), so that several
  server instances accept each other's cookies with no coordination.
  Scheduled cookies are minted with the key of the generation of `now`
  and checked with the key of the generation of their issue time
  (derived if not cached), so acceptance depends only on the cookie's age,
  not on when a set was refreshed.
  `CookieSecret` is wiped on drop.
- `CookieError` with a `Disposition`: an invalid cookie (`Malformed`,
  `UnknownKey`, `Expired`, `FromFuture`, `BadTag`) maps to illegal_parameter
  in DTLS 1.3 and to a new HelloVerifyRequest in DTLS 1.2; local errors are
  `Refused`.
