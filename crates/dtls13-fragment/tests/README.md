# Tests of dtls13-fragment

No vector file is new here: `captures.rs` reads the dimpl 0.9.0 captures of
`dtls13-codec` (`../dtls13-codec/tests/vectors/`, see the README there for
their source).

| Test | What it checks | Against |
|---|---|---|
| `src/*.rs` (unit) | Range merging and holes, empty messages, the fragmenter's edges, ACK encoding, eviction and epoch filter, the `message_seq` counter at 65535, error dispositions | RFC 9147 §5.2, §5.5, §7 |
| `reassembly.rs` | Messages in and out of order, old messages (`next_receive_seq`), overlapping retransmission with smaller fragments, duplicates, the `out_of_order` ACK trigger, changed bytes, inconsistent length and type, fragments past the end, the per-type limits at and past the boundary, messages too far ahead, the ahead budget that keeps room for the next message, limit validation, the last `message_seq`, several fragments in one record, errors that change nothing | The RFC sentence quoted in each test (RFC 9147 §5.2, §5.5, §7.1; erratum 8048); docs/DESIGN.md §5.4 |
| `flight.rs` | Packing and exact cover of the first transmission, the 10-record cap and rounds, partial ACKs (only the rest resent), repeated and unknown ACKs, an ACK naming a higher epoch, implicit acknowledgement, epochs kept per message, retransmission with smaller records, a DTLS 1.2 flight with ChangeCipherSpec resent whole and byte for byte, empty messages, small buffers, flight bounds, forgotten records, shared `Arc` bodies | RFC 9147 §4.2.1, §5.5, §5.8.1, §5.8.3, §7, §7.2, erratum 8108; RFC 6347 §4.2.4 |
| `timer.rs` | The doubling schedule (1, 2, 4 ... 60 s), giving up after 7, RTT samples (1.5 x, floor and cap), the value kept across flights and reset after 10 x idleness, the peer-retransmission rate limit, a 400 ms profile, bad configurations | RFC 9147 §5.8.1, §5.8.2; RFC 6347 §4.2.4, §4.2.4.1; docs/DESIGN.md §5.5 |
| `properties.rs` | proptest: any order with duplicates and overlaps gives the original; a missing fragment never completes; interleaved messages come out in order; a changed byte is refused at that byte; the memory bounds under arbitrary fragments; the fragmenter covers exactly once within the size; over random ACK subsets, acknowledged bytes are never resent and unacknowledged ones always are; timer bounds; ACK contents. Also 300 seeded flights through the codec into a reassembler with 40 % loss, changing record sizes, with and without ACKs | RFC 9147 §5.5, §5.8.2, §7, §7.2 |
| `captures.rs` | The unprotected handshake messages of the dimpl 0.9.0 DTLS 1.2 and DTLS 1.3 captures reassembled (types and order checked, the DTLS 1.2 transcript form equal to the record bytes), then split into random small fragments at two sizes, duplicated, shuffled and reassembled to the same messages | dimpl 0.9.0 (`dimpl-0.9.0_dtls12_0[0-3]`, `dimpl-0.9.0_dtls13_0[0-3]`) |
| `simulation.rs` | A two-party exchange (a server flight of four messages, the client's final flight of three, the final ACK) over a seeded network with loss up to 40 %, duplication, reordering and a changing path MTU, 1000 seeds: every message arrives intact and in order, at most 10 records per transmission, and every recovery path (timeout, partial ACK, the peer's retransmission, the ACK repeated in FINISHED) is taken. `SIM_SEED=<n>` replays one seed | RFC 9147 §5.5, §5.8, §7 |

The fuzz targets `fragment_reassembly` and `fragment_flight` are in `fuzz/`
(seeds in `fuzz/seeds/`).
