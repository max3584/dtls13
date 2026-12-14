# Test vectors of `dtls13::crypto`

Known-answer vectors for the provider conformance suite
(`dtls13_crypto::conformance`) and the aws-lc-rs tests. Every set has its own
README with the source, the licence and what was kept. No GPL-licensed
source was used.

| Directory | Source | Licence |
|---|---|---|
| [nist-cavp](nist-cavp/README.md) | NIST CAVP test vectors (AES-GCM, SHA-2, ECC CDH, ECDSA) | Public domain in the US (work of the US government) |
| [nist-acvp](nist-acvp/README.md) | NIST ACVP-Server ML-KEM-768 vectors (FIPS 203) | Public domain in the US (work of the US government) |
| [rfc](rfc/README.md) | RFC 4231, 5869, 7748, 8032, 8439, 9001 and FIPS 197 examples | IETF Trust Legal Provisions (test values cited with attribution); FIPS 197 is public domain |
| [wycheproof](wycheproof/README.md) | Project Wycheproof (C2SP) | Apache-2.0 ([LICENSE](wycheproof/LICENSE)) |

## Format

The files are plain text, parsed by `dtls13_crypto::conformance::vectors`:
records of `name = value` lines separated by blank lines, `#` comment lines,
values in lowercase hex unless the file header says otherwise. Each file
header names its source file and the fields.

`tools/convert.py` produced every file except `rfc/rfc7748_x25519.txt` and
`rfc/sn_mask.txt`, which were transcribed by hand from the RFC text (the
script also holds the hand-transcribed RFC 9001 Appendix A.5 record of
`rfc/rfc8439_chacha20_poly1305.txt`). The tests check all of them against
aws-lc-rs. To regenerate,
download the originals listed in each README into one directory laid out as
the script's docstring says, and run

```sh
python3 -I vectors/tools/convert.py <download dir> vectors
```
