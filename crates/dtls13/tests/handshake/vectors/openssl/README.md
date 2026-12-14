# Recorded OpenSSL 4.1.1 handshakes

Each file is one DTLS 1.3 handshake between OpenSSL 4.1.1's client
(`openssl s_client -dtls1_3`, Apache-2.0, built from the release tarball
`openssl-4.1.1.tar.gz`, SHA-256
`cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`) and
this crate's server over UDP on the loopback, recorded on 2026-12-09 (22
cases in M9; `defaults` again and eight new X25519MLKEM768 cases in M10)
and 2026-12-10 (two cases of the streamed ClientHello1, `hybrid_lost_tail`
and `hybrid_middle_fragment_lost`, and two recorded again:
`hybrid_lost_fragments`, whose second fragment, arriving before the first,
is no longer held, so the HelloRetryRequest follows the client's
retransmission one datagram later, and `p384_aes256`, whose cookie now
binds ClientHello1 with SHA-256 whatever the suite; the others replay byte
for byte) by
`tests/openssl.rs` with

```sh
OPENSSL_BIN=/path/to/openssl-4.1.1/apps/openssl DTLS13_RECORD_DIR=dir \
    cargo test -p dtls13 --features client --test handshake_openssl -- --ignored --test-threads 1
```

and replayed on every `cargo test` by `tests/recorded.rs`. The cases (one
file each, named after the case) are the table `CASES` of
`tests/common/interop.rs`: OpenSSL's defaults (X25519MLKEM768); the
hybrid group on a 1500-byte path (fragmented ClientHellos, the server's
MTU 1472 or 1200, the first or the second fragment lost, random loss) and
on a 600-byte path (three fragments, the middle one lost), alone, asked for by a
HelloRetryRequest and asked away from, and under
`CookiePolicy::WhenNeeded`; each group (X25519,
secp256r1, secp384r1); each server key type (ECDSA P-256 and P-384,
Ed25519) and cipher suite; a HelloRetryRequest that asks for another group;
`CookiePolicy::WhenNeeded` with a large and with a small ClientHello, and
with a 482-byte one whose ServerHello datagram is lost;
client certificates (P-256, Ed25519, optional and absent); KeyUpdates from
either side; small MTUs on both sides (the server's flight and the
client's certificate flight fragmented); chosen lost datagrams (the
server's whole flight, its datagram with the ServerHello alone, the
client's final flight, the server's ACK of it with the NewSessionTicket,
the server's KeyUpdate) and random loss. Every server here sends the
empty NewSessionTicket (the default). Two more, `large_records` (DTLS
1.3) and `dtls12_large_records`, were recorded on 2026-12-10: application
data records far longer than the MTU both ways (2^14 bytes of text that
s_client writes as records of 16383 and 1 bytes, and one record from the
server with as much data as OpenSSL takes: 2^14 bytes in DTLS 1.2, 2^14 -
1 in DTLS 1.3, see `openssl_max_data` in `tests/openssl.rs`), with the
server's MTU 200 and s_client's 400.

## What a file holds

The server side of the handshake: every call the test made on the
acceptor and the connection, with its time in microseconds from the
start, and everything that came out, in order.

| Line | Meaning |
|---|---|
| `case = name` | The case of `CASES` (the server's configuration) |
| `openssl = ...`, `client = ...` | OpenSSL's version and the client's command line |
| `signature = hex` | The signatures the server's key made, in order |
| `encapsulation = hex hex hex` | The server's ML-KEM encapsulations, in order: SHA-256 of the client's encapsulation key, the ciphertext, the ML-KEM shared secret |
| `in t hex` | A datagram from the client, given to the server at `t` |
| `lost-in t hex` | A datagram from the client that the test dropped |
| `timeout t` | `handle_timeout` |
| `send t hex` | `send` of this application data (the echo, or the long record of the `large_records` cases) |
| `key-update t 0/1` | `key_update`, with `request_peer` |
| `close t` | `close` |
| `out hex` | A datagram the server sent |
| `lost-out hex` | A datagram the server sent that the test dropped |
| `recv hex` | Application data the server received |
| `event text` | An event (`Debug` form), or what the acceptor did |

## How the replay is deterministic

The replay builds the case's server again and makes the same calls at
the same times; every `out` must come out byte for byte, and the `recv`
and `event` lines must match. The client's side needs nothing: its
datagrams are in the file. The server's randomness is fixed by the test
harness (`tests/common/interop.rs`), in the recording and in the replay
alike:

- the provider (`DeterministicProvider`) is aws-lc-rs with `fill_random`
  from a SHA-256 counter (the server random) and ECDHE groups with fixed
  private keys, so the server's key share and the shared secret depend on
  the client's share only;
- ML-KEM encapsulation is randomized inside aws-lc-rs, which has no
  deterministic API, so the file keeps each encapsulation
  (`encapsulation` lines) and the replay's KEM returns them in order,
  after the FIPS 203 §7.2 key check and after checking the digest of the
  key it is asked to encapsulate to; the X25519 half of X25519MLKEM768 is
  the fixed X25519 key above. The ML-KEM secret of a test handshake is
  no secret, and OpenSSL decapsulated the ciphertext to it, or the
  recorded handshake would not have completed;
- ECDSA signatures are randomized, so the file keeps the signatures the
  server made (`signature` lines) and the replay's key returns them in
  order, after verifying each one over what the replayed server asks it to
  sign (Ed25519 signatures are deterministic anyway);
- the cookie secret and the wall clock (`TimeProvider`) are fixed; the
  monotonic time is the recorded offset from the start.

These are test-only: the "random" values are public.

## When the replay fails

If a change makes the server send different bytes, every later datagram
of OpenSSL in the file no longer fits (its Finished covers the server's
messages), so the replay fails even when the change is correct. Record
the files again then: the interop workflow
(`.github/workflows/interop.yml`) uploads fresh recordings of every case
as the artifact `openssl-recordings`; or run the command above with a
local OpenSSL 4.1 build.
