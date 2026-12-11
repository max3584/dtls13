# Changelog

All notable changes to `dtls13-handshake` are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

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

### Changed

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

### Added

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

### Fixed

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
