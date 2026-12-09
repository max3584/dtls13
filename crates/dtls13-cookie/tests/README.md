# Tests of dtls13-cookie

No vector file is new here: `captures.rs` reads the RFC 8448 §5 messages and
the OpenSSL 3.5.7 and dimpl 0.9.0 captures of `dtls13-codec`
(`../dtls13-codec/tests/vectors/`, see the README there for their source).
The test provider in `common/mod.rs` wraps the aws-lc-rs provider and counts
`ct_eq` calls (and can leave out HMAC, HKDF or the random number generator).

| Test | What it checks | Against |
|---|---|---|
| `src/*.rs` (unit) | Address encodings (IPv4, IPv6 with scope id, mapped IPv4, opaque), configuration ranges, the 32-bit timestamp and its wrap, the DTLS 1.3 layout and its parser (flags, hash lengths, trailing bytes), error dispositions and alerts | RFC 9147 §5.1; docs/DESIGN.md §3.9, §11 (Q10) |
| `dtls13.rs` | Round trips for every suite, with and without a group and `extra`; length bounds; illegal_parameter for an invalid cookie; another IP, port or family refused, the mapped IPv4 address accepted; expiry and skew at and past each boundary; the 2106 wrap; every byte and bit changed; every truncation and extension; the other version's cookies; same secret accepts, other secret refuses; unknown key ids; `ct_eq` used once per verification and never before the cheap checks; minting refuses a hash of the wrong length, an unknown suite, a long `extra`, a short buffer; no secret in `Debug` | RFC 9147 §5.1, RFC 8446 §4.2.2, docs/DESIGN.md §3.9, §5.6, §9.1 |
| `dtls12.rs` | The 21-byte cookie (at most 32 and 255); each ClientHello field (version, random, session id, suites, their order, compression methods) bound, with no collisions between length-prefixed fields; IP and port; every rejection treated as no cookie; expiry and skew; every byte and bit; long suite lists (past the stack buffer, up to the length prefix's limit); fields past their length prefix refused as local errors; `from_client_hello` | RFC 6347 §4.2.1 |
| `rotation.rs` | Manual rotation keeps the previous key and a second rotation drops it; `retire_previous`; key ids must differ and are authenticated; two instances with one seed accept each other's cookies; cookies across a period boundary and from an instance whose clock is ahead; two generations old refused; `refresh` within a period, by one step, by jumps both ways, at generation 0 and at the end of time; stepping equals deriving; a short schedule; configuration and provider errors (no HMAC, no HKDF, no random; a failed rotation changes nothing); random keys differ; one key set shared by threads | RFC 9147 §5.1, RFC 6347 §4.2.1 (key rotation with an overlap); docs/DESIGN.md §3.9, §4.3 |
| `properties.rs` | proptest: round trips for any state, address and time; any tampering refused; arbitrary bytes never verify (both versions); any other address refused; exactly the ages from `-max_skew` to `lifetime` accepted for any configuration and moment; after `k` manual rotations accepted iff `k <= 1`; on a schedule, accepted iff fresh; DTLS 1.2 round trip and any changed field refused | RFC 9147 §5.1, RFC 6347 §4.2.1 |
| `allocation.rs` | With a counting global allocator (per thread): verifying a DTLS 1.3 or DTLS 1.2 cookie, valid or not, and minting one allocate nothing on the Rust heap, also for a ClientHello with 120 suites and a 32-byte session id | docs/DESIGN.md §4.1, §9.1 ("no allocation before a valid cookie") |
| `captures.rs` | The stateless HelloRetryRequest of RFC 8448 §5 and of the dimpl 0.9.0 DTLS 1.3 capture: the transcript rebuilt from our cookie (`ClientHello1Hash::new`, `Transcript::after_hello_retry`) equals the stateful one, before and after ClientHello2; a HelloRetryRequest with our cookie encoded and decoded with dtls13-codec, verified, and rebuilt byte for byte from the state; the DTLS 1.2 ClientHello pairs of OpenSSL 3.5.7 and dimpl 0.9.0 have the same bound fields, so our cookie for the first verifies with the second, and another connection's ClientHello is refused | RFC 8448 §5; RFC 8446 §4.4.1 (RFC 9846 §4.1); RFC 6347 §4.2.1; OpenSSL 3.5.7, dimpl 0.9.0 |

The fuzz target `cookie_verify` is in `fuzz/` (seeds in
`fuzz/seeds/cookie_verify/`): arbitrary bytes never verify, and a genuine
cookie with an arbitrary mask, from an arbitrary address, at an arbitrary
age, after 0 to 3 rotations, verifies exactly when nothing changed, the
address is the same, the age is in range and the key is held.
