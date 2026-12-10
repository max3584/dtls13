# Changelog

All notable changes to `dtls13-codec` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

Adding a typed `Extension` variant (or a typed form in another message
context) changes what used to decode as `Extension::Unknown`. Such additions
are listed under "Changed", not only "Added", because code matching on
`Unknown` for that type stops seeing it.

## Unreleased

### Changed

- `name()` (and so `Debug`) of the code points gives the names of the
  IANA TLS registries: `X25519MLKEM768`, `SecP256r1MLKEM768`,
  `key_share`, `close_notify`, `ACK`, `extended_main_secret` (was the
  Rust constant's name, such as `X25519_MLKEM768` or `KEY_SHARE`). The
  `_RESERVED` suffix the registry gives the values TLS 1.3 no longer uses
  is left out (`hello_verify_request`); `ProtocolVersion` and
  `AlertLevel`, which have no registry, give `DTLS 1.2` and `fatal`.

### Added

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
