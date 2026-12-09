# Changelog

All notable changes to `dtls13-keys` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- HKDF-Expand-Label and Derive-Secret (RFC 8446 §7.1) with the label prefix
  as a parameter: `LabelPrefix::DTLS13` (`"dtls13"`, RFC 9147 §5.9) and
  `LabelPrefix::TLS13` (`"tls13 "`, for the RFC 8448 vectors). The
  `HkdfLabel` bounds are enforced: labels of 1 to 249 bytes, contexts of
  at most 255 bytes, outputs of at most `255 * Hash.length` bytes.
- The DTLS 1.3 key schedule without PSKs: `KeySchedule` (early secret),
  `HandshakeSchedule` (handshake secret), the handshake and application
  traffic secrets (`TrafficSecret`, epochs 2 and 3) and the exporter master
  secret (`Exporter`). Each stage consumes the previous one.
- Record protection keys per epoch (`TrafficSecret::keys`): an AEAD key
  holding its IV (`NonceMode::xor`) and the record number mask key from
  `sn_key` (RFC 9147 §4.2.3). Raw key bytes never leave the crate.
- KeyUpdate (`TrafficSecret::into_next`, "traffic upd", RFC 8446 §7.2),
  refused for handshake secrets and when the epoch would pass `2^64 - 1`.
- Finished values and their constant-time check (RFC 8446 §4.4.4).
- Exporters (RFC 8446 §7.5), for DTLS-SRTP among others.
- The DTLS 1.3 transcript hash (`Transcript`, RFC 9147 §5.2) with the
  HelloRetryRequest `message_hash` (RFC 8446 §4.4.1), for a stateful server
  (`replace_with_message_hash`) and a stateless one
  (`client_hello1_hash` for the cookie, `from_client_hello1_hash` to
  restart).
- The DTLS 1.2 transcript hash (`Transcript12`) with the DTLS header fields
  as if unfragmented (RFC 6347 §4.2.6).
- The TLS 1.2 PRF (`prf_tls12`, RFC 5246 §5), the extended master secret
  (`MasterSecret12::extended`, RFC 7627 §4), the key block with the
  suite's nonce construction (RFC 5246 §6.3, RFC 5288 §3, RFC 7905 §2),
  Finished (RFC 5246 §7.4.9) and exporters (RFC 5705 §4). The original
  master secret derivation without EMS is not provided.
- `KeyError`, which maps to the alert to send.
