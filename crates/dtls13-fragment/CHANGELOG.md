# Changelog

All notable changes to `dtls13-fragment` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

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
