# Test vectors

Known-answer inputs for `tests/vectors.rs` and the seed corpus under
`fuzz/seeds/`. None of them comes from GPL-licensed software. Every file was
made locally on 2026-12-09, except the RFC 8448 extracts.

## Captures from independent implementations

### OpenSSL 3.5.7 (Apache-2.0), DTLS 1.2

The OpenSSL 3.5.7 command-line client of the build host
(`OpenSSL 3.5.7 9 Jun 2026`) against a small UDP listener in `tools/`.

| File | What |
|---|---|
| `openssl-3.5.7_dtls12_clienthello1.bin` | First ClientHello datagram, no cookie |
| `openssl-3.5.7_dtls12_clienthello2_cookie.bin` | Second ClientHello, echoing the cookie of `script_dtls12_helloverifyrequest.bin` |
| `openssl-3.5.7_dtls12_clienthello_alpn.bin` | A ClientHello with SNI `example.com` and ALPN `h2`, `http/1.1` |
| `script_dtls12_helloverifyrequest.bin` | The HelloVerifyRequest `tools/hvr.py` sent back. Written by our script from RFC 6347 §4.2.1, **not** an independent capture |

How they were made:

```sh
python3 -I tools/hvr.py openssl-3.5.7_dtls12 45112 &
openssl s_client -dtls1_2 -connect 127.0.0.1:45112 -servername dtls.example -alpn webrtc,c-webrtc </dev/null
# clienthello_alpn: tools/capture.py (saves the first datagram), then
openssl s_client -dtls1_2 -connect 127.0.0.1:45111 -servername example.com -alpn h2,http/1.1 </dev/null
```

### OpenSSL 3.5.7, TLS 1.3 (for the X25519MLKEM768 key share)

`openssl-3.5.7_tls13_clienthello_x25519mlkem768.bin` is a **TLS** (not DTLS)
ClientHello record from `openssl s_client -tls1_3 -servername pq.example`,
saved by `tools/tcpcap.py`. OpenSSL 3.5 has no DTLS 1.3, but its TLS 1.3
ClientHello offers X25519MLKEM768 (0x11EC) with a 1216-byte share. The
extension block has the same format in DTLS 1.3, so the test decodes only
that block.

### dimpl 0.9.0 (MIT / Apache-2.0), DTLS 1.3 and DTLS 1.2

`tools/dimpl_capture.rs` drives a dimpl client against a dimpl server in
memory (dimpl is sans-I/O) and saves every datagram. It was built in a
scratch project with this manifest:

```toml
[dependencies]
dimpl = { version = "=0.9.0", default-features = false, features = ["rust-crypto"] }
```

and an ECDSA P-256 self-signed certificate made with
`openssl ecparam -name prime256v1 -genkey`, `openssl pkcs8 -topk8 -outform DER`
and `openssl req -new -x509 -subj /CN=dimpl-capture -outform DER`. The
private key is not in this repository; the certificate appears in the
captured Certificate messages.

`dimpl-0.9.0_<run>_<nn>_<direction>.bin`: datagram number `nn`, client to
server (`c2s`) or server to client (`s2c`), for three runs:

| Run | Flights |
|---|---|
| `dtls13` | ClientHello, HelloRetryRequest with a cookie, ClientHello with the cookie, ServerHello plus five protected records (unified headers, epoch 2), the client's protected flight, a protected ACK (epoch 3) |
| `dtls12` | ClientHello, HelloVerifyRequest, ClientHello with the cookie, ServerHello / Certificate / ServerKeyExchange / CertificateRequest / ServerHelloDone, the client flight up to ChangeCipherSpec and the encrypted Finished, the server's ChangeCipherSpec and Finished |
| `auto` | A dual-version ClientHello (DTLS 1.3 and 1.2 offered) against a DTLS 1.2 server |

dimpl 0.9 has no ML-KEM, so these hellos carry X25519 shares only.

## RFC 8448 message bytes

`rfc8448_*.hex` are TLS 1.3 handshake messages (with their 4-byte TLS
handshake header) copied from RFC 8448 by `tools/rfc8448.py`, which takes
the hex after "(N octets):" and checks the count. The message bodies of TLS
1.3 and DTLS 1.3 are the same (RFC 9147 §5.2; only `legacy_version` values
differ, which the codec does not interpret), except the ClientHello, which
in DTLS has the extra `legacy_cookie` field; the tests decode only the
extension block of those.

| File | RFC 8448 section |
|---|---|
| `rfc8448_s3_*` | §3, simple 1-RTT handshake |
| `rfc8448_s5_*` | §5, HelloRetryRequest |
| `rfc8448_s6_*` | §6, client authentication |

## Missing: DTLS 1.3 from OpenSSL

No independent DTLS 1.3 capture other than dimpl could be made locally:
DTLS 1.3 needs OpenSSL 4.1, which no distribution ships yet, and building it
on the development host was not possible. TODO: the interop workflow
(milestone M9 in docs/DESIGN.md) builds OpenSSL 4.1.x in CI; add its
`s_client -dtls1_3` ClientHello (with and without X25519MLKEM768) and a
recorded handshake here.
