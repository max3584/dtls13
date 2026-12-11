# Changelog

All notable changes to `dtls13-record` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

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
