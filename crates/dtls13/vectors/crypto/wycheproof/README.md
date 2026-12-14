# Project Wycheproof vectors

Source: Project Wycheproof, now maintained by C2SP,
<https://github.com/C2SP/wycheproof>, directory `testvectors_v1/` (branch
`main`, downloaded on 2026-12-09).

| File | Original | Kept |
|---|---|---|
| `aes_gcm.txt` | `aes_gcm_test.json` | Groups with a 96-bit IV and a 128-bit tag, 128- and 256-bit keys |
| `chacha20_poly1305.txt` | `chacha20_poly1305_test.json` | Groups with a 96-bit IV and a 128-bit tag |
| `hkdf_sha256.txt`, `hkdf_sha384.txt` | `hkdf_sha256_test.json`, `hkdf_sha384_test.json` | All |
| `hmac_sha256.txt`, `hmac_sha384.txt` | `hmac_sha256_test.json`, `hmac_sha384_test.json` | All (truncated-tag groups compare a prefix) |
| `x25519.txt` | `x25519_test.json` | All |
| `ecdh_secp256r1.txt`, `ecdh_secp384r1.txt` | `ecdh_secp256r1_ecpoint_test.json`, `ecdh_secp384r1_ecpoint_test.json` | All |
| `ecdsa_p256_sha256.txt`, `ecdsa_p384_sha384.txt` | `ecdsa_secp256r1_sha256_test.json`, `ecdsa_secp384r1_sha384_test.json` | All (DER signatures) |
| `ed25519.txt` | `ed25519_test.json` | All |
| `mlkem768_encaps.txt` | `mlkem_768_encaps_test.json` | Encapsulation keys only: all ModulusOverflow and wrong-length keys, the first 20 other invalid keys, the first 10 valid keys |

The `result` field is Wycheproof's: `valid`, `invalid` or `acceptable`
(either outcome is allowed, except where TLS is stricter: compressed points
must be refused, and an all-zero X25519 secret must be refused).

Licence: Apache License 2.0, copied in [LICENSE](LICENSE) as the licence
requires. The files here are a reformatted subset; the values are unchanged.
