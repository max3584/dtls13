# Changelog

All notable changes to `dtls13` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## 0.1.0 - 2026-12-14

The first release on crates.io.

The library was a family of crates until M14; it is one crate now. The
changes of each former crate are listed below under its module.

### Changed

- (M14) The public API of the first release: only what a user of a
  sans-I/O DTLS library needs is public (docs/DESIGN.md §3.13, "As
  implemented (M14): the public API of 0.1.0"). `dtls13::server`,
  `dtls13::client`, `Error`, `Event`, `ServerConfig`, the provider API of
  `dtls13::crypto`, the certificate types and verifiers of `dtls13::cert`
  and the cookie keys of `dtls13::cookie` stay public. `dtls13::codec`
  keeps the code points, `DtlsVersion`, `Limits`, `DistinguishedName` and
  `DecodeErrorKind`; `dtls13::record` keeps `RecordConfig`, `RecordError`,
  `Discard` and `Misuse`; `dtls13::fragment` keeps `TimerConfig` and
  `ReassemblyLimits`. Everything else became internal: the record layers,
  fragmentation, flights, the timer and the ACK tracker, the key schedule
  (`dtls13::keys` is gone from the public API), the encoding and decoding
  of handshake messages, cookie minting and checking (`HrrState`,
  `ClientHelloParams`, `CookieKeys::mint_dtls13` and the like), the
  signature contents and scheme rules (`tls13_signed_content`,
  `select_scheme`, `usable_for_handshake`, `CLIENT_CONTEXT`,
  `SERVER_CONTEXT`, `PAD_LEN`, `Side`), `CertInfo` and `KeyType`,
  `CertifiedKey::suitability`, `key_type`, `certificate_body` and
  `sign_certificate_verify`, and the `disposition` methods of
  `CertError`, `CookieError` and `RecordError` (`is_invalid`,
  `is_discard`, `is_fatal` and `alert` remain).
- (M14) `dtls13::server` no longer re-exports `ClientConfig`,
  `ClientConfigBuilder` and `ClientConnection`: they are in
  `dtls13::client`, and the client's code is built only with the
  `client` feature.
- (M14) `dangerous-keylog` and `tls13-prefix` turn on
  `unstable-internals`: they act on the key schedule, which is internal.
- (M14) The overview of the server's and the client's state machines is
  the documentation of `dtls13::server` and `dtls13::client`.
- (M14) One crate: `dtls13-codec`, `dtls13-crypto`, `dtls13-keys`,
  `dtls13-record`, `dtls13-fragment`, `dtls13-cookie`, `dtls13-cert` and
  `dtls13-handshake` are now the modules `dtls13::codec`, `crypto`, `keys`,
  `record`, `fragment`, `cookie`, `cert` and (private) `handshake`, the
  last public as `dtls13::server` and `dtls13::client` as before. The
  paths of `dtls13` are unchanged; what was `dtls13_codec::X` is
  `dtls13::codec::X`. The features of the former crates are features of
  `dtls13` with the same names: `conformance`, `dangerous-keylog` and
  `tls13-prefix` (off by default). Only `dtls13` will be published
  (docs/DESIGN.md §11).

### Added

- (M14) `examples/learning_sut.rs`: the system under test of the
  state-machine learning with DTLS-Fuzzer (state-learning/,
  docs/DESIGN.md §9.6).

- (M14) The feature `unstable-internals`: the internals, reachable (and
  hidden from the documentation) for this repository's integration tests
  and fuzz targets. **Not part of the stable API**: semver does not apply
  to it, and anything behind it may change or go away in any release.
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

- `dtls13::codec`, `dtls13::record` and `dtls13::fragment` (re-exports of
  the former crates, now the public parts listed under "Changed").
- `dtls13::crypto`, a re-export of `dtls13-crypto`, and the default feature
  `aws-lc-rs` that builds its aws-lc-rs provider.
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

The sections below are the history of the former crates, by module.
Much of what they list is internal now (see "Changed" above); it is kept
as the record of how the parts were built.

### `dtls13::codec`, formerly the crate `dtls13-codec`

Adding a typed `Extension` variant (or a typed form in another message
context) changes what used to decode as `Extension::Unknown`. Such additions
are listed under "Changed", not only "Added", because code matching on
`Unknown` for that type stops seeing it.

#### Changed

- `name()` (and so `Debug`) of the code points gives the names of the
  IANA TLS registries: `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `key_share`, `close_notify`, `ACK`, `extended_main_secret` (was the
  Rust constant's name, such as `X25519_MLKEM768` or `KEY_SHARE`). The
  `_RESERVED` suffix the registry gives the values TLS 1.3 no longer uses
  is left out (`hello_verify_request`); `ProtocolVersion` and
  `AlertLevel`, which have no registry, give `DTLS 1.2` and `fatal`.

#### Added

- `CipherSuite::TLS_FALLBACK_SCSV` (RFC 7507), for the DTLS 1.2 server's
  inappropriate_fallback check.
- Record framing for DTLS 1.3 and DTLS 1.2: DTLSPlaintext, the unified
  header of DTLSCiphertext (RFC 9147 §4), the DTLS 1.2 record with a
  connection ID (RFC 9146 §4), demultiplexing by the first byte (RFC 9147
  §4.1) and the inner plaintext (RFC 8446 §5.2).
- The DTLSHandshake header with message_seq, fragment_offset and
  fragment_length (RFC 9147 §5.2, RFC 6347 §4.2.2).
- Handshake messages: ClientHello, ServerHello and HelloRetryRequest,
  HelloVerifyRequest, EncryptedExtensions, Certificate, CertificateRequest,
  CertificateVerify, Finished, KeyUpdate, NewSessionTicket, and for DTLS 1.2
  Certificate, CertificateRequest, ServerKeyExchange and ClientKeyExchange
  (ECDHE).
- Alerts and ACKs (RFC 9147 §7).
- Extensions: server_name, supported_groups, ec_point_formats,
  signature_algorithms, signature_algorithms_cert, ALPN,
  extended_master_secret, record_size_limit, renegotiation_info,
  supported_versions, cookie, certificate_authorities and key_share
  (including the X25519MLKEM768 share lengths of RFC 10024); unknown
  extensions are kept.
- `Limits` caps on extension count, key share count and handshake message
  length, applied when decoding (receiver policy; decoding is linear
  whatever they are).
- `RecordError` for datagrams that cannot be framed; it never maps to an
  alert (RFC 9147 §4.5.2).
- Encoding refuses what decoding refuses: bounds, duplicate extensions, key
  share groups and server name types, and extensions that do not belong in
  their message (`Extension::belongs_in`).
- `UnifiedHeader::encode` and `UnifiedHeader::aad` for the AEAD additional
  data (RFC 9147 §4).

### `dtls13::crypto`, formerly the crate `dtls13-crypto`

#### Changed

- `KxPending::agree(&self, peer_share)` (required): completes the key
  exchange and keeps the private key, so that the same key pair can be
  completed again with another value. `finish` is now a provided method
  that calls it. Implementations of `KxPending` implement `agree` instead
  of `finish`. The DTLS 1.2 server needs it: its ClientKeyExchange comes
  unprotected and may be forged (docs/DESIGN.md §3.12, "As implemented
  (M11)").

#### Added

- The provider traits: `CryptoProvider`; AEAD (`AeadAlgorithm`, `AeadKey`)
  for AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 with their usage limits
  (RFC 8446 §5.5, RFC 9147 §4.5.3), keyed by sequence number: the key holds
  its IV (`NonceMode`, the TLS 1.3 XOR form or the DTLS 1.2 AES-GCM salt
  form) and refuses to seal a sequence number twice (`SealCounter`); the DTLS 1.3 record number mask
  (`SnMaskAlgorithm`, `SnMaskKey`, RFC 9147 §4.2.3); hashes, HMAC and HKDF
  with SHA-256 and SHA-384; key exchange (`KxGroup`, `KxPending`) and ML-KEM
  (`Kem`, `KemDecapsulationKey`); signatures (`SignatureVerifier`,
  `SigningKey`) for ECDSA P-256/SHA-256, ECDSA P-384/SHA-384 and Ed25519;
  random numbers and constant-time comparison.
- `SignatureVerifier::verify_dtls12` (default: `verify`): DTLS 1.2 ECDSA
  code points name the hash only, so the curve comes from the key (RFC 8446
  §4.2.3, RFC 5246 §7.4.1.4.1); the aws-lc-rs provider verifies P-256 and
  P-384 keys with SHA-256 and SHA-384 either way. `ecdsa_scheme_of_key`.
- `Tls13Suite` and `Tls12Suite`, which bundle the primitives of a cipher
  suite and check them against the code point.
- `X25519MlKem768`, the RFC 10024 hybrid group built from any provider's
  ML-KEM-768 and X25519, with the FIPS 203 §7.2 encapsulation key check
  (`check_encapsulation_key`) run by the server whatever the provider does.
- Input checks shared by providers: `check_ecdhe_share` (share length and
  uncompressed point form, RFC 8446 §4.2.8.2), `check_x25519_shared_secret`
  (the all-zero result, RFC 8446 §7.4.2), `check_expand` (the HKDF limits
  of RFC 5869) and `check_signature_public_key` (uncompressed ECDSA keys;
  canonical Ed25519 keys not of small order).
- Secret containers `Secret`, `Tag` and `SharedSecret`, wiped on drop and
  never printed; `HashOutput` for public hash values.
- Typed errors `CryptoError` and `KxError` that map to the alerts RFC 8446
  and RFC 10024 require.
- The aws-lc-rs provider (`aws_lc_rs`, feature `aws-lc-rs`, on by default).
- The provider conformance suite (`conformance`, feature `conformance`)
  with known-answer vectors from NIST CAVP and ACVP, RFC 4231, 5869, 7748,
  8032, 8439 and 9001, FIPS 197 and Project Wycheproof.

### `dtls13::keys`, formerly the crate `dtls13-keys`

#### Added

- HKDF-Expand-Label and Derive-Secret (RFC 8446 §7.1) with the label prefix
  as a parameter: `LabelPrefix::DTLS13` (`"dtls13"`, RFC 9147 §5.9), and
  `LabelPrefix::TLS13` (`"tls13 "`, for the RFC 8448 vectors) only with
  the test feature `tls13-prefix`. The
  `HkdfLabel` bounds are enforced: labels of 1 to 249 bytes, contexts of
  at most 255 bytes, outputs of at most `255 * Hash.length` bytes.
- The DTLS 1.3 key schedule without PSKs: `KeySchedule` (early secret),
  `HandshakeSchedule` (handshake secret), the handshake and application
  traffic secrets (`TrafficSecret`, epochs 2 and 3) and the exporter master
  secret (`Exporter`). Each stage consumes the previous one.
- Record protection keys per epoch: an AEAD key holding its IV
  (`NonceMode::xor`) and the record number mask key from `sn_key` (RFC
  9147 §4.2.3). Sealing keys come out once per secret
  (`TrafficSecret::write_keys`, `WriteKeys`), so one sequence number check
  covers every nonce of the epoch; opening keys (`read_keys`, `ReadKeys`,
  `OpenKey`) can be derived again and cannot seal. Raw key bytes never
  leave the crate.
- KeyUpdate (`TrafficSecret::into_next`, "traffic upd", RFC 8446 §7.2),
  refused for handshake secrets and when the epoch would pass `2^64 - 1`.
- Finished values and their constant-time check (RFC 8446 §4.4.4).
- Exporters (RFC 8446 §7.5), for DTLS-SRTP among others.
- The DTLS 1.3 transcript hash (`Transcript`, RFC 9147 §5.2) with the
  HelloRetryRequest `message_hash` (RFC 8446 §4.4.1) in one step, for a
  stateful server (`add_hello_retry_request`) and a stateless one
  (`client_hello1_hash`, a `ClientHello1Hash` tied to its suite, for the
  cookie; `after_hello_retry` to restart). Plain `add` refuses a
  HelloRetryRequest and `message_hash`. `ClientHello1Hash` documents what
  the cookie must bind.
- The DTLS 1.2 transcript hash (`Transcript12`) with the DTLS header fields
  as if unfragmented (RFC 6347 §4.2.6); it checks the first message, a
  repeated ClientHello and each sender's `message_seq` order.
- The TLS 1.2 PRF (`prf_tls12`, RFC 5246 §5), the extended master secret
  (`MasterSecret12::extended`, RFC 7627 §4), the key block with the
  suite's nonce construction (RFC 5246 §6.3, RFC 5288 §3, RFC 7905 §2),
  given out once,
  Finished (RFC 5246 §7.4.9) and exporters (RFC 5705 §4). The original
  master secret derivation without EMS is not provided.
- `KeyError`, which maps to the alert to send, with the `Input` and
  `Misuse` enums saying which length or rule failed.
- The feature `dangerous-keylog` (off by default): reading and injecting
  secret bytes (`dangerous_secret`, `dangerous_from_secret`) for key logs
  and tests.

#### Changed

- `WriteKeys::epoch` and `ReadKeys::epoch` are read-only accessors instead
  of public fields, so the epoch handed to the record layer is always the
  traffic secret's.

### `dtls13::record`, formerly the crate `dtls13-record`

#### Added

- (M13) `RecordLayer13::next_write_seq`: the next sequence number of an
  epoch, so that a client carries its epoch-0 numbering over to the layer
  of the cipher suite the ServerHello chose.
- (M13) `RecordLayer12::next_write_seq`, its DTLS 1.2 counterpart (the
  DTLS 1.2 client carries its numbering over to the keys of another
  transcript).
- `RecordLayer13`, the DTLS 1.3 record layer (RFC 9147 §4): sealing of
  DTLSInnerPlaintext with padding under a unified header (8- or 16-bit
  sequence number, with or without a length), the AEAD with the header
  (sequence number unmasked) as additional data and the 64-bit sequence
  number as the nonce input, and the record number mask (§4.2.3); opening
  with the epoch from its two bits and the sequence number from its 8 or 16
  bits (§4.2.2), records of less than 16 bytes of ciphertext refused
  (§4.2.3), the content type found behind the padding and an all-zero
  plaintext refused with unexpected_message (RFC 8446 §5.4). Unprotected
  epoch-0 records are sealed and passed through.
- Keys per epoch, taken by value from `dtls13-keys` (`WriteKeys` once per
  epoch, `ReadKeys`): two write epochs (retransmissions use the epoch of
  the original, RFC 9147 §4.2.1) and up to three consecutive read epochs
  (the previous one for reordered records until `retire_read`, the one in
  use, and the next one after the peer's KeyUpdate, RFC 9147 §8). Senders
  stop at epoch `2^48 - 1` (§8).
- `RecordLayer12`, the DTLS 1.2 record layer for the AEAD suites (RFC 6347
  §4.1, RFC 5246 §6.2.3.3, RFC 5288 §3, RFC 7905 §2): the additional data
  with `epoch || sequence_number` and the wire version, the AES-GCM explicit
  nonce (`epoch || sequence_number` when sealing, read from the record when
  opening), one protected epoch from `Tls12Keys`.
- `ReplayWindow` (RFC 9147 §4.5.1, RFC 6347 §4.1.2.6): 32 to 1024 records,
  128 by default, moved only by records that deprotected correctly.
- `reconstruct_seq` and `reconstruct_epoch` (RFC 9147 §4.2.2).
- The AEAD limits per key (RFC 8446 §5.5, RFC 9147 §4.5.3): sealing is
  refused at the confidentiality limit (`KeyExhausted`), with
  `needs_key_update` before it; failed deprotections are counted, with
  `should_request_key_update` before the integrity limit, and past it the
  keys are dropped (a newer epoch exists) or the connection must close
  (`AuthFailureLimit`). The limits can be lowered, never raised.
- Record sizes: 2^14 bytes of content, 2^14 + 1 of DTLS 1.3 inner
  plaintext, 2^14 + 256 of DTLS 1.3 and 2^14 + 2048 of DTLS 1.2 ciphertext,
  and the record_size_limit of each side (RFC 8449 §4, counting the content
  type and padding in DTLS 1.3), with `max_payload`, `overhead` and
  `max_payload_within` for the path MTU (RFC 9147 §4.4).
- Several records per datagram, opened one at a time with a
  `DatagramCursor` (keys can be installed between records) or all at once
  with `open_datagram`, in place.
- `RecordError` with a `Disposition`: invalid records are discarded
  silently (RFC 9147 §4.5.2) with the reason in `Discard`; fatal errors say
  their alert; local refusals change nothing. After a fatal error the
  layer is spent and returns it from every call (an alert can still be
  sealed).
- `Opened::is_protected`, and `refuse_unprotected` to discard epoch-0
  records once the handshake no longer needs them (RFC 9147 §5.8.1, §6.1,
  §7; RFC 6347 §4.2.4).
- Caps on the records opened, and on failed deprotections, per datagram
  (`RecordConfig::max_records_per_datagram`,
  `max_failures_per_datagram`).
- `SeqLen`, `WriteUsage` and `ReadUsage`.

### `dtls13::fragment`, formerly the crate `dtls13-fragment`

#### Added

- `FlightConfig::partial_fragment_ends_record` (on in
  `FlightConfig::dtls12`): a fragment that is not a whole message is the
  last one in its record, for webrtc-rs `dtls` 0.17, which slices a
  record's fragments by their message length.
- `Reassembler::next_ready_protection`: whether the message `pop` would
  return is protected, without taking it (the DTLS 1.2 server leaves an
  early protected Finished in place until the ChangeCipherSpec).
- `Reassembler::received_bytes`: the bytes received so far of the
  messages held (the pending ClientHello pool of dtls13-handshake ranks
  its hellos by it).
- `Reassembler` (RFC 9147 §5.2, §5.5; RFC 6347 §4.2.3): handshake fragments
  in any order, duplicated or overlapping, become complete messages in
  `message_seq` order (`Message`, with the header bytes the DTLS 1.3 and
  DTLS 1.2 transcripts need). Fragments of delivered messages are reported
  as `Push::Old`; protected fragments that disagree on the length, the
  type or a byte already received are refused (illegal_parameter).
- `Protection`: each fragment says whether its record was authenticated.
  Unprotected fragments (DTLS 1.3 epoch 0, DTLS 1.2 before Finished) are
  only ever dropped (`UnprotectedRejected`), never fatal; they never
  override protected bytes, a newer unprotected version of a message
  replaces a disagreeing older one (last writer wins), protected messages
  evict unprotected ones and unprotected messages evict unprotected ones
  farther ahead when room is short, `has_started` counts protected
  fragments only, and `refuse_unprotected` shuts unprotected fragments out
  once every remaining message is protected.
- `ReassemblyLimits`: per-type message limits (ClientHello 8 KiB,
  Certificate 16 KiB, 4 KiB for the server's larger messages, 1 KiB
  otherwise), 24 KiB buffered in all with 8 KiB of it for messages past the
  next one (so the next message always fits), 8 messages ahead, 32 holes
  per message. Over a limit a fragment is dropped, never buffered.
- `Fragmenter`: messages split into non-overlapping fragments that fit a
  record (RFC 9147 §5.5), whole or for a byte range.
- `Flight`: the outgoing flight, kept for retransmission (RFC 9147 §5.7,
  §5.8): records written one at a time with fragments of consecutive
  messages of one epoch, retransmissions in the epoch of the original
  (§4.2.1), at most 10 records per transmission for DTLS 1.3 (§5.8.3,
  `FlightConfig::dtls13`, with `round_pending` to send the rest early) and
  the whole flight every time for DTLS 1.2 (`FlightConfig::dtls12`), ACKs
  looked up by record number, acknowledged
  fragments left out of later transmissions (§7.2), implicit
  acknowledgement by the peer's next flight, round-trip samples, and the
  DTLS 1.2 ChangeCipherSpec in its place in the flight (RFC 6347 §4.2.4).
  An ACK that names a higher epoch than its own is refused
  (illegal_parameter; RFC 9147 §7, erratum 8108).
- `RetransmitTimer` (RFC 9147 §5.8.2, RFC 6347 §4.2.4.1): 1 s initial,
  doubling up to 60 s, 7 retransmissions by default, 1.5 times a measured
  round trip (at least 100 ms), the reset after idleness, the ACK delay of
  §7.1, and a rate limit of one resend per timer value when the peer
  retransmits.
- `AckTracker` (RFC 9147 §7, §7.1): up to 64 record numbers to
  acknowledge, ACKs written in increasing order, only for records of the
  ACK's epoch or lower, records not yet acknowledged first when space is
  short, and when an ACK is due.
- `SendSequence`: the sender's `message_seq`, which never wraps (RFC 9147
  §5.2, erratum 8048).
- `FragmentError` with a `Disposition` (drop, fatal, refused) and the alert
  of each fatal error.

### `dtls13::cookie`, formerly the crate `dtls13-cookie`

#### Added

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

### `dtls13::cert`, formerly the crate `dtls13-cert`

#### Added

- (M13) `ServerCertVerifier` and `ServerCertVerified` (the client's side):
  the server's chain for a `ServerName` (DNS name or IP address), its
  signature, and the schemes the client offers. `WebPkiServerVerifier`
  (feature `webpki`): rustls-webpki path building with id-kp-serverAuth,
  the name check (DNS names with wildcards, IP address names, never the
  common name), optional CRLs, extra chain algorithms for RSA CAs; the
  server's key must be ECDSA P-256, ECDSA P-384 or Ed25519.
  `danger::AcceptAnyServerCert` accepts any chain and name but checks the
  server's signature. New fixtures for the name checks
  (`tests/fixtures/generate-names.sh`).
- `CertifiedKey`: a certificate chain with the key of its end-entity
  certificate (ECDSA P-256, ECDSA P-384 or Ed25519; RSA is refused), loaded
  through the crypto provider from PKCS #8 or SEC 1, checked against the
  certificate (same public key and scheme, digitalSignature allowed, RFC
  8446 §4.4.2.2), with the Certificate message bodies of DTLS 1.3 and DTLS
  1.2 encoded once and shared. `suitability` says whether it fits a
  ClientHello (`ClientHelloInfo`): the CertificateVerify scheme offered in
  signature_algorithms, the DTLS 1.2 curve in supported_groups (RFC 8422
  §5.3), the chain's signatures against signature_algorithms_cert (or
  signature_algorithms) with the fallback chain of RFC 8446 §4.4.2.2 and
  no unadvertised SHA-1, and certificate_authorities as a preference.
- `ResolvesServerCert`, with `StaticCertResolver`, `SniCertResolver` (by
  server name, case-insensitive, with a default; names checked against the
  certificates with the `webpki` feature) and `choose_key`.
- Handshake signatures: `tls13_signed_content` (64 x 0x20, the context
  string of the server or the client, 0x00, the transcript hash; RFC 8446
  §4.4.3), `dtls12_server_key_exchange_content` (RFC 8422 §5.4),
  `CertifiedKey::sign` and `sign_certificate_verify`, `verify_signature`
  (scheme offered, usable in the version and fitting the certificate's key,
  key usage allowing digitalSignature; then the signature; in DTLS 1.2 the
  ECDSA values name only the hash and fit any P-256 or P-384 key), `usable_for_handshake` (no SHA-1, MD5, SHA-224 or
  DSA; no RSASSA-PKCS1-v1_5 in DTLS 1.3) and `select_scheme`.
- `ClientCertVerifier` (whether to request a client certificate, whether it
  is mandatory, CA hints, chain and CertificateVerify verification) and,
  behind the default feature `webpki`, `WebPkiClientVerifier` on
  rustls-webpki 0.103: path building to the trust anchors, validity at a
  time the caller passes in, id-kp-clientAuth, digitalSignature in the
  client's key usage, name and basic constraints,
  optional CRLs (depth, unknown status and expiry policies), chain
  signatures checked by the crypto provider (ECDSA P-256 / SHA-256, ECDSA
  P-384 / SHA-384, Ed25519) plus optional extra algorithms for CAs.
- `CertInfo`: the key type, public key, signature algorithm, issuer,
  subject and key usage of a DER certificate, read strictly without
  validation.
- `CertError` with a `Disposition` (fatal or refused) and the alert of RFC
  8446 §6.2 for each kind (`alert_for` gives handshake_failure instead of
  certificate_required in DTLS 1.2); `ConfigError` for configuration
  mistakes.

### `dtls13::server` and `dtls13::client` (the handshake), formerly the crate `dtls13-handshake`

#### Added

- (M13) The DTLS 1.3 client: `ClientConnection` (the same sans-I/O calls
  as `ServerConnection`), `ClientConfig` and `ClientConfigBuilder` (main
  settings: the server certificate verifier, a client certificate, ALPN,
  MTU, timeouts; advanced ones with derived defaults, among them the
  first key shares: the first group and, after a hybrid one, the first
  classical one). The ClientHello and ClientHello2 after a
  HelloRetryRequest (a cookie, a requested group, X25519MLKEM768), sent
  in fragments within the MTU; the server's certificate verified for the
  connection's name (DNS or IP address); client certificates; ALPN;
  record_size_limit; KeyUpdates both ways; the exporter; close. What the
  server sends before its keys are in use is never fatal: alerts and
  ACKs are ignored, every HelloRetryRequest and ServerHello is a
  candidate (16 at most, cheap: a trial read layer each; one key
  agreement per ServerHello) until a protected record picks one;
  records that no candidate opens yet are kept and tried again when one
  is added (with the new candidates only); a full table gives way at
  random, not by anything the peer can count up, and a ServerHello in
  pieces is reassembled apart from forged pieces (32 copies, the least
  recently added to gives way) (docs/DESIGN.md §3.12, "As implemented (M13)"). The final flight is retransmitted until an ACK or
  a post-handshake message of the server acknowledges it; data may go
  from `Event::HandshakeComplete` on.
- (M13) The DTLS 1.2 client, with the `dtls12` feature: the ClientHello
  offers both versions (`ClientConfigBuilder::with_versions`,
  `with_dtls12_cipher_suites`); a DTLS 1.2 server's HelloVerifyRequest,
  ServerHello and the rest of its first flight are taken as candidates
  like the DTLS 1.3 ones (the ServerKeyExchange signature over both
  randoms picks the server's), with the extended master secret required,
  renegotiation refused and the downgrade sentinel refused when DTLS 1.3
  was offered (RFC 8446 §4.1.3); then flight 5 (a client certificate if
  asked for), the server's Finished, application data, the exporter and
  close. `ClientConnection::version` reports DTLS 1.2 once its first
  flight is taken; `key_update` is `Error::Unsupported` there. After a
  change of cookie the client sends a Finished for each ClientHello2 the
  server may have taken, and the server's Finished tells which (flight 5
  is then made again with that transcript's Finished)
  (docs/DESIGN.md §3.12, "As implemented (M13): the DTLS 1.2 client").
- `Stats::hello_retry_requests`, `Stats::hello_verify_requests`,
  `Stats::transcript_switches`; `Stats::flight_restarts` also counts the
  client's extra epoch-0 candidates.

#### Changed

- (M14) DTLS 1.3 server and client: a protected handshake message the
  state cannot take is refused with unexpected_message by its type
  before its body is decoded (RFC 8446 §4); one whose body did not
  decode was refused with the decoding's alert (decode_error or
  illegal_parameter). Found by state-machine learning (docs/DESIGN.md
  §9.6).

- `ServerConnection::send` is no longer limited by the MTU: a record
  carries up to the client's record_size_limit, else 2^14 bytes of data
  in DTLS 1.2 and 2^14 - 1 in DTLS 1.3 (one byte under the RFC: OpenSSL
  4.1's DTLS 1.3 refuses a full-size record with record_overflow,
  docs/DESIGN.md §9.5; a client that announces a record_size_limit of
  2^14 + 1 gets 2^14) (application data is never split across
  records, so a record longer than the path MTU is fragmented by IP). The
  MTU still shapes the handshake flights, ACKs and alerts. The record is
  sealed into the caller's buffer as before, so the connection's memory
  does not grow; raising the MTU to send large records is no longer
  needed. `PayloadTooLarge` now means the protocol limit only; an `out`
  too short for the record is `BufferTooSmall { needed }` (docs/DESIGN.md
  §4.2, "Application data and the MTU").

  Migrating: a caller that passes an `out` of MTU size gets
  `BufferTooSmall { needed }` for data that does not fit it where it got
  `PayloadTooLarge { max }`; give `send` an `out` of `MAX_RECORD_LEN`
  bytes to send any record. Records longer than the path MTU, refused
  before, now go out as one datagram that IP fragments (or that a path
  with DF set drops); a caller that relied on the refusal checks the
  length itself. Peers have their own receive limits: webrtc-rs `dtls`
  0.17 reads datagrams into 8192 bytes and loses longer records, and
  OpenSSL 4.1's DTLS 1.3 refuses a record with the full 2^14 bytes
  (record_overflow; docs/DESIGN.md §9.5), which the DTLS 1.3 cap above
  avoids.
- The `Display` of errors that name an alert gives the alert's IANA name
  through the codec's `AlertDescription::name` (for example "sent
  handshake_failure", was "sent HANDSHAKE_FAILURE").
- The pending ClientHello pool streams a fragmented ClientHello1 that
  will get a HelloRetryRequest anyway (`CookiePolicy::Always`, or
  `accept_requiring_cookie`): its fragments are taken in order into the
  hashes the cookie needs and a parser that keeps only what the
  HelloRetryRequest and `ChooseConfig` read, about 1.7 KB per pending
  hello whatever its length (the HelloRetryRequest and its cookie are the
  bytes the whole hello gets). Fragments past a gap are dropped (up to 64
  bytes held) and the client's retransmission fills it. ClientHello2s and
  `CookiePolicy::WhenNeeded` hellos are still buffered whole, the
  ClientHello2s of addresses sent a HelloRetryRequest recently in a
  reserved quarter of the pool (docs/DESIGN.md §7, "As implemented
  (streaming)").
- The cookie binds ClientHello1's fields with SHA-256 whatever the
  suite (it was the suite's hash).
- `ENTRY_OVERHEAD` is 1536 (was 2048): the pool's bookkeeping is lighter.
- `PoolConfig` has three settings, `max_bytes` (now 2 MiB), `streaming`
  (on) and `lifetime` (now a keepalive: 5 s without new bytes); the
  others moved to `PoolConfig::tuning` (`PoolTuning`), whose defaults
  follow from the budget and the lifetime.

- `ServerConnection` is one type for both versions (DTLS 1.3, and DTLS
  1.2 with the `dtls12` feature); `version()` says which.
  `ServerConnection::key_update` on a DTLS 1.2 connection is the new
  `Error::Unsupported`.
- `DropReason::NotDtls13` became `DropReason::UnsupportedVersion`: the
  ClientHello offers no version the chosen configuration speaks.
- `ChooseConfig` sees the `ClientHelloInfo` of the highest version the
  client offers.
- The DTLS 1.3 alerts and the HelloRetryRequest are unchanged: the
  recorded OpenSSL 4.1.1 handshakes replay byte for byte.

- `Acceptor::route` sends a retransmitted later fragment of a
  connection's own ClientHello to the connection during the handshake,
  which compares its bytes; after a mismatch (a hello joined wrongly from
  unprotected fragments) the hello's fragments go to the acceptor, whose
  validated connection replaces it. A fragment of another ClientHello
  goes to the acceptor.
- `DropReason::Fragmented` now means a ClientHello fragment the pool did
  not take, or a ClientHello longer than `MAX_CLIENT_HELLO_LEN`.

#### Added

- `Acceptor::validate` and `Acceptor::validate_requiring_cookie`, which
  answer as `accept` and `accept_requiring_cookie` do but return
  `Accept::Validated(ValidatedHello)` where those would build a
  connection: the cookie checked and the parameters negotiated, no key
  exchange or signature yet. `ValidatedHello::build` makes the
  connection later (in another task, after the embedder's admission
  checks). `accept` is unchanged: the same output, allocations and
  recorded vectors (docs/DESIGN.md §4.2, "Admission before the expensive
  part").
- `MAX_RECORD_LEN` (2^14 + 256): an `out` buffer that holds any record
  `send` writes.
- `PoolTuning` (the reserve for ClientHello2s, the address cache, the
  absolute lifetime, the stale threshold, the bytes held out of order,
  ACK requests, the per-address limits), `PoolConfig::effective_*`,
  `Accept::PendingAck` (an ACK of a streamed ClientHello's records after a
  gap, with `PoolTuning::ack_requests`; off by default, OpenSSL 4.1.1
  refuses it), `DropReason::RetryBuffered` (a streamed hello answered
  after its retransmission), `ChooseConfig::provider` (the provider that
  hashes streamed hellos),
  `Acceptor::with_crypto_provider`, `pending_streamed_hellos`,
  `pending_reserved_bytes`, `recently_retried`, and the constants
  `DEFAULT_POOL_OUT_OF_ORDER_BYTES` and `DEFAULT_HRR_CACHE_LIFETIME`.

- The DTLS 1.2 server (RFC 6347, RFC 5246, RFC 8422), feature `dtls12`
  (default): the acceptor answers a DTLS 1.2 ClientHello with a
  stateless HelloVerifyRequest (RFC 6347 §4.2.1; a new one for an
  invalid cookie, no alert) and makes a connection after a valid cookie;
  ECDHE_ECDSA with AES-GCM and ChaCha20-Poly1305 only; X25519, P-256,
  P-384; ECDSA P-256, P-384 and Ed25519 server keys; extended master
  secret required (RFC 7627); renegotiation refused (renegotiation_info
  answered, RFC 5746; a no_renegotiation warning for a renegotiating
  ClientHello); client certificates; the downgrade sentinel when the
  server also speaks DTLS 1.3 (RFC 8446 §4.1.3) and inappropriate_fallback
  for TLS_FALLBACK_SCSV (RFC 7507); retransmission of every flight (RFC
  6347 §4.2.4); exporters (RFC 5705). The client's unprotected flight is
  taken provisionally: no forged unprotected record ends the connection or
  keeps its handshake from completing (docs/DESIGN.md §3.12, "As
  implemented (M11)"). use_srtp is not negotiated.
- `ServerConfigBuilder::with_versions`, `with_dtls12_cipher_suites`;
  `ServerConfig::versions`, `supports`, `dtls12_cipher_suites`;
  `DEFAULT_VERSIONS`, `DEFAULT_DTLS12_CIPHER_SUITES`;
  `Stats::flight_restarts`; `Error::Unsupported`.

- The pending ClientHello pool of the `Acceptor` (docs/DESIGN.md §7.2):
  a ClientHello in several fragments (an X25519MLKEM768 hello on a path
  with a 1500-byte MTU) is reassembled before the cookie is computed or
  checked, then answered as an unfragmented one. Bounded in all (1 MiB)
  and per address (4 hellos, 16 KiB), hellos up to 8 KiB, 10 s from the
  first fragment, hellos of 256 bytes and up; a new hello takes room only
  from a hello that received fewer bytes per byte charged, or one older
  than `STALE_AFTER` (2 s). `Accept::Pending`, `PoolConfig`,
  `Acceptor::with_pool_config`, `pending_hellos`, `pending_bytes`,
  `expire_pending`, `ENTRY_OVERHEAD` and the `DEFAULT_POOL_*` constants.
- The `mlkem` feature (default): X25519MLKEM768 first in `DEFAULT_GROUPS`
  (docs/DESIGN.md §7.4). With the cookie exchange, a client that lists it
  but sent only a classical share is asked for it in the
  HelloRetryRequest.

- `Acceptor::route` and `Route`: where a datagram goes (the connection,
  `accept`, or `accept_requiring_cookie`), from the datagram and the
  address's connection, by the rules of RFC 9147 §5.11 (the routing of
  docs/DESIGN.md §4.3 in one call).
- `ServerConfigBuilder::with_idle_timeout` (off by default) and
  `Error::IdleTimeout`: an established connection ends, with a
  close_notify, when no authentic record came from the client for that
  long; the deadline is part of `poll_timeout`.
- `ServerConfigBuilder::with_empty_session_ticket` (on by default): one
  NewSessionTicket with `ticket_lifetime` 0 after the handshake, as its own
  post-handshake flight; no resumption is offered. OpenSSL 4.1.1's client
  otherwise stalls after a handshake whose first flight datagram was lost
  (docs/DESIGN.md §9.5). A `key_update` waits until it is acknowledged.
- `Acceptor` (RFC 9147 §5.1): the stateless first step of a DTLS 1.3
  server. A ClientHello without a cookie gets a HelloRetryRequest whose
  cookie (`dtls13-cookie`) carries the cipher suite, the requested group,
  `Hash(ClientHello1)` and a digest of the ClientHello fields ClientHello2
  must repeat (RFC 8446 §4.1.2); nothing is kept and nothing is allocated
  (a counting-allocator test). A valid cookie gives a `ServerConnection`
  whose transcript restarts from the cookie (RFC 8446 §4.4.1); an invalid
  one gets illegal_parameter. Before the address is validated nothing else
  is answered, and replies stay within three times the datagram.
  `CookiePolicy::Always` and `CookiePolicy::WhenNeeded`; `ChooseConfig`
  picks the configuration per ClientHello; `Acceptor::is_client_hello` and
  `Acceptor::client_hello_random` route datagrams cheaply;
  `Acceptor::accept_requiring_cookie` and
  `AcceptedHello::may_replace_existing` keep a live association from
  being replaced by an unvalidated ClientHello (RFC 9147 §5.11).
- `ServerConnection`: the DTLS 1.3 server state machine. ServerHello,
  EncryptedExtensions (server_name, ALPN, record_size_limit), Certificate,
  CertificateVerify and Finished; retransmission on timeout, on a partial
  ACK and (rate-limited) on the client's retransmission (RFC 9147 §5.8); the
  client's Finished verified in constant time; ACKs (RFC 9147 §7);
  application data decrypted in place (`Incoming`); close_notify; alerts
  sent once; the handshake deadline; exporters; `memory_usage` and
  `Stats`. Unprotected (epoch-0) alerts, ACKs and handshake fragments are
  never trusted.
- `ServerConfig` and its builder: cipher suites and groups in order of
  preference, the certificate resolver, ALPN, limits, timers, MTU,
  record_size_limit, the wall clock (`TimeProvider`).
- `Error` with `Disposition` and the alert of each error; `Event`.
- Client certificates: `ServerConfigBuilder::with_client_cert_verifier`
  sends a CertificateRequest (the verifier's schemes and CA names), checks
  the client's chain (`verify_client_cert`, at the configuration's wall
  clock) and its CertificateVerify, ends the handshake with
  certificate_required or the verifier's alert when authentication is
  mandatory and goes on unauthenticated otherwise (RFC 8446 §4.4.2.4); a
  CertificateVerify that fails always ends it (RFC 8446 §4.4.3).
  `ServerConnection::peer_certificates`.
- KeyUpdate (RFC 8446 §4.6.3, RFC 9147 §8): the client's KeyUpdates
  (checked to come in its current epoch, one at a time), the server's own
  (`ServerConnection::key_update`, on the client's update_requested at
  most once per `key_update_answer_interval`, and by itself near the AEAD
  limits), each acknowledged before the new keys are used, retransmitted
  as its own flight; `Event::KeyUpdated`; the old read keys retired after
  `old_epoch_linger`. Every update_requested is answered (deferred, not
  dropped, by the rate limit or an update in flight); application data
  leaves `KEY_UPDATE_RESERVE` sequence numbers of an epoch for the
  KeyUpdate and ACKs. A mandatory client verifier is always asked for a
  certificate. After the handshake ACKs may name records of a
  higher epoch than their own (RFC 9147 §7 restricts that during the
  handshake only).

#### Fixed

- DTLS 1.3: the record_size_limit in EncryptedExtensions is at most
  2^14 + 1, as RFC 8449 §4 requires, whatever `with_record_size_limit`
  says (it was sent as configured; DTLS 1.2 already clamped it).

- `CookiePolicy::WhenNeeded` no longer starts a connection whose first
  flight would not fit twice in three times the ClientHello: such a hello
  gets the cookie exchange instead. The flight held back by the
  anti-amplification limit waited for the client, and a client need not
  acknowledge a partial flight (RFC 9147 §7.3); OpenSSL 4.1's sends
  nothing after a ServerHello, so its handshakes stalled until the
  deadline, also after a single lost datagram. The bound is computed
  before the key exchange and the signature and counts the client's
  record_size_limit.
