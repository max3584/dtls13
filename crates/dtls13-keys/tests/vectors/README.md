# Test vectors of dtls13-keys

Known answers for the key schedule, the transcript hash and the DTLS 1.2
PRF. No file comes from GPL-licensed software, and no value in them was
computed by this crate. The files are plain text: records of `name = value`
lines separated by blank lines, `#` comments, values in lowercase hex.

| File | Source | What it checks |
|---|---|---|
| `rfc8448_s3.txt`, `rfc8448_s5.txt` | RFC 8448 §3 and §5 | The TLS 1.3 schedule with the `"tls13 "` prefix |
| `dtls13_schedule.txt` | `tools/derive.py` (independent Python) | The DTLS 1.3 schedule with the `"dtls13"` prefix |
| `tls12_prf_birr-pixton.txt` | IETF TLS list, 2009 | The TLS 1.2 PRF |
| `tls12_prf.txt` | `tools/derive.py`, checked against OpenSSL | EMS, key block, Finished, exporters |
| `dimpl-0.9.0_*.txt` | dimpl 0.9.0 handshakes, `tools/dimpl_keys.rs` | Everything, against another implementation |

## RFC 8448 (TLS 1.3 traces)

`rfc8448_s3.txt` (§3, simple 1-RTT handshake) and `rfc8448_s5.txt` (§5,
HelloRetryRequest) hold every step of those sections, in order, as the RFC
prints them: each record names the RFC line of its step. They were made by

```sh
python3 -I tools/rfc8448.py rfc8448.txt .
```

from https://www.rfc-editor.org/rfc/rfc8448.txt (fetched 2026-12-09). The
script checks each value's octet count against the count the RFC prints.
The tests recompute every HKDF-Expand-Label step from its printed `info`
(so the `HkdfLabel` encoding is checked byte for byte), run both handshakes
through the public API, and seal every protected record of the traces with
the derived keys to compare with the RFC's ciphertext. RFC 8448 uses the
TLS 1.3 prefix; these vectors check the schedule, and the DTLS prefix is
checked by the two sources below.

## DTLS 1.3 with the "dtls13" prefix

There are no published DTLS 1.3 key schedule vectors (no RFC; no draft found
on datatracker on 2026-12-09). Two independent sources are used instead.

### tools/derive.py

`dtls13_schedule.txt` and `tls12_prf.txt` were computed by

```sh
python3 -I tools/derive.py . --openssl
```

with Python's `hmac` and `hashlib` only, from the RFC text (RFC 8446 §7,
RFC 9147 §4.2.3 and §5.9, RFC 5246 §5 and §6.3, RFC 7627, RFC 5705). Before
writing anything, the script checks its own HKDF code against RFC 8448 §3
and its PRF against the Birr-Pixton vectors below; with `--openssl` it also
checks every DTLS 1.2 value against `openssl kdf TLS1-PRF` (OpenSSL 3.5.7).
The DTLS 1.3 file has one vector per cipher suite (one through a
HelloRetryRequest whose body carries the HelloRetryRequest random of RFC
8446 §4.1.3, one with a 64-byte shared secret, the X25519MLKEM768 size), with every secret, key, IV and `sn_key`, both Finished values, three
KeyUpdates each way and two exporter outputs. The message bodies are
deterministic filler: the schedule does not parse them.

### dimpl 0.9.0 (MIT / Apache-2.0)

`dimpl-0.9.0_dtls13_{aes128,aes256,chacha20}.txt` and
`dimpl-0.9.0_dtls12_{aes128,aes256,chacha20}.txt` are handshakes between a
dimpl client and a dimpl server in memory, one per cipher suite, recorded
on 2026-12-09 by `tools/dimpl_keys.rs`, built in a scratch project with

```toml
[dependencies]
dimpl = { version = "=0.9.0", default-features = false, features = ["rust-crypto"] }
```

and an ECDSA P-256 self-signed certificate (`openssl ecparam -name
prime256v1 -genkey`, `openssl pkcs8 -topk8`, `openssl req -new -x509 -subj
/CN=dimpl-capture`). The private key is not in this repository. The tool
wraps dimpl's own X25519 to record the shared secret; everything else in
the files (every datagram, the application data, the DTLS-SRTP keying
material dimpl exported) is dimpl's output.

- DTLS 1.3: ClientHello, HelloRetryRequest with a cookie, ClientHello2,
  the server flight with a CertificateRequest, the client's certificate
  flight, then application data with `aead_encryption_limit(3)`, so that
  both sides send KeyUpdates: the client's records reach epoch 5, the
  server's epoch 6.
- DTLS 1.2: HelloVerifyRequest, the full handshake with extended master
  secret and client certificates, application data.

From the shared secret and the recorded messages, `tests/dimpl.rs` derives
every key with this crate, decrypts every protected record, verifies both
Finished messages, follows the KeyUpdates, recovers the application data,
and reproduces the exported keying material.

Seen while making them: dimpl's client answers a KeyUpdate with
`update_requested` by sending a second KeyUpdate before its own first one
was acknowledged, which RFC 9147 §8 forbids ("implementations MUST NOT ...
send a new KeyUpdate until the previous KeyUpdate has been acknowledged"),
and then moves only one epoch forward. The test therefore takes the key
generation from the record's epoch, not from the number of KeyUpdate
messages.

## TLS 1.2 PRF (Birr-Pixton)

`tls12_prf_birr-pixton.txt` holds the SHA-256 and SHA-384 vectors of
Joseph Birr-Pixton, "[TLS] TLS1.2 PRF test vectors", IETF TLS list,
2009-04-22,
https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/
(attachment `tls1.2-prf-test-vectors.txt`, converted from its hex dumps).
The widely used TLS 1.2 PRF vectors; RFC 5246 has none. The same values
come out of `openssl kdf TLS1-PRF`.

## OpenSSL 4.1 DTLS 1.3 handshakes

docs/DESIGN.md §9.1 also planned recorded OpenSSL 4.1 DTLS 1.3 handshakes
with key logs. They came with the interop workflow (milestone M9) in
another form: `dtls13-handshake` replays twenty recorded handshakes of
OpenSSL 4.1.1's client against its server
(`../../dtls13-handshake/tests/vectors/openssl/`), byte for byte, with the
server's key exchange made deterministic. In each, OpenSSL verified the
server's Finished and decrypted its records, and the server, with this
crate's key schedule, decrypted OpenSSL's records and verified its
Finished, so the schedule (with the `"dtls13"` prefix, `sn_key` and
KeyUpdates) is checked against OpenSSL there.
