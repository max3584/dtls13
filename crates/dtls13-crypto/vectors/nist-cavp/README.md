# NIST CAVP vectors

Source: the Cryptographic Algorithm Validation Program of NIST,
<https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program>,
downloaded on 2026-12-09:

| File | Archive | Original file and section |
|---|---|---|
| `aes128_gcm.txt`, `aes256_gcm.txt` | `documents/mac/gcmtestvectors.zip` | `gcmEncryptExtIV{128,256}.rsp` (first 3 counts) and `gcmDecrypt{128,256}.rsp` (first 5 counts, including FAIL cases) of every group with IVlen = 96 and Taglen = 128 |
| `sha256.txt`, `sha384.txt` | `documents/shs/shabytetestvectors.zip` | `SHA{256,384}ShortMsg.rsp` (all) and `SHA{256,384}LongMsg.rsp` (first 4) |
| `ecdh_p256.txt`, `ecdh_p384.txt` | `documents/components/ecccdhtestvectors.zip` | `KAS_ECC_CDH_PrimitiveTest.txt`, sections `[P-256]` and `[P-384]` |
| `ecdsa_p256_sha256_sigver.txt`, `ecdsa_p384_sha384_sigver.txt` | `documents/dss/186-4ecdsatestvectors.zip` | `SigVer.rsp`, sections `[P-256,SHA-256]` and `[P-384,SHA-384]` |
| `ecdsa_p256_sha256_siggen.txt`, `ecdsa_p384_sha384_siggen.txt` | `documents/dss/186-4ecdsatestvectors.zip` | `SigGen.txt`, the same sections (with the private key d) |

Only the parameters TLS 1.3 and DTLS use were kept (96-bit nonces, 128-bit
tags, the P-256/SHA-256 and P-384/SHA-384 pairings). The values are
unchanged; points are written as `04 || x || y`, and ECDSA `(r, s)` pairs are
DER-encoded by the tests.

Licence: works of the US government, not subject to copyright in the
United States (17 U.S.C. §105); NIST publishes them for anyone to use.
