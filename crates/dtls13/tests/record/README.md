# Tests of `dtls13::record`

No vector file is new here: the known-answer tests read the files of
`dtls13::keys` (`../keys/vectors/`, see the README there for
their sources). Nothing in them was computed by this crate.

| Test | What it checks | Against |
|---|---|---|
| `src/record/inner.rs` (unit) | Every protected record of RFC 8448 §3 sealed byte for byte and opened by the crate's inner-plaintext code, with the TLS 5-byte header as additional data; padding; an all-zero plaintext | RFC 8448 §3 (`rfc8448_s3.txt`) |
| `src/record/window.rs`, `src/record/seq.rs` (unit) | Window edges; reconstruction examples | RFC 9147 §4.2.2, §4.5.1 |
| `dimpl.rs` | The six dimpl 0.9.0 handshakes (DTLS 1.3 and 1.2, three suites each) opened record by record through `RecordLayer13` / `RecordLayer12` with keys from `dtls13::keys`; no record refused; the application data as dimpl sent it; every record sealed again and compared (DTLS 1.2 AES-GCM excepted: dimpl's explicit nonces are random) | dimpl 0.9.0 (`dimpl-0.9.0_*.txt`) |
| `roundtrip.rs` | The DTLS 1.3 header bits, record number mask and additional data recomputed from the receiver's keys; the DTLS 1.2 additional data and explicit nonce recomputed and opened with a separately derived key; every single-bit flip refused; several records per datagram; sequence numbers across the 8- and 16-bit wraps; the size helpers; no secret in `Debug` (the detector of `dtls13::crypto`'s conformance suite) | RFC 9147 §4, §4.2.2, §4.2.3; RFC 5246 §6.2.3.3, RFC 5288 §3, RFC 6347 §4.1.2.1 |
| `negative.rs` | Ciphertext under 16 bytes; bad tags (dropped, counted); the integrity limit (fatal, or old keys dropped); the confidentiality limit near and at; sequence and epoch exhaustion; oversize plaintext and ciphertext; record_size_limit; all-zero plaintext; unknown and retired epochs; the epoch bits ambiguity; the C bit without a connection ID; DTLS 1.2 explicit nonce lengths; replays; wrong layouts; key installation rules | The RFC sentence quoted in each test |
| `properties.rs` | The replay window against a set model; order independence; sequence number reconstruction against a brute-force oracle written from the RFC text; epoch reconstruction; duplicates and reordering through both layers; forgeries never move the window; round trips | RFC 9147 §4.2.2, §4.5.1 |
| `regressions.rs` | The probes of the independent review of the M5 pull request, as assertions: 71,990,528 sequence reconstruction cases against a second oracle (candidates `k * 2^n + low`), forgeries against a waiting epoch, one waiting epoch at most, no epoch installed twice, the layer spent after a fatal error, the integrity limit with a waiting epoch, epoch-0 records after the handshake, seal limits, per-datagram caps | RFC 9147 §4.2.2, §4.5.3, §8; the review |
| `simulation.rs` | A seeded network (loss, duplication, reordering, forgeries, very late copies) with KeyUpdates, ACKs and grace periods, about 18,000 records: nothing accepted twice or forged, every genuine record that arrives in time accepted | RFC 9147 §4.2.1, §4.5.1, §8 |

The fuzz targets `record_open`, `record_roundtrip` and `replay_window` are in
`fuzz/` (seeds in `fuzz/seeds/`).
