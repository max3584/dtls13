# Changelog

All notable changes to `dtls13-keys` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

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

### Changed

- `WriteKeys::epoch` and `ReadKeys::epoch` are read-only accessors instead
  of public fields, so the epoch handed to the record layer is always the
  traffic secret's.
