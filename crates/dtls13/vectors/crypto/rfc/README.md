# Vectors from RFCs and FIPS 197

| File | Source |
|---|---|
| `rfc4231_hmac_sha256.txt`, `rfc4231_hmac_sha384.txt` | RFC 4231 §4.2 to §4.8 (test cases 1 to 7; case 5 is truncated to 128 bits) |
| `rfc5869_hkdf_sha256.txt` | RFC 5869 Appendix A.1 to A.3 (the SHA-256 cases; A.4 to A.7 use SHA-1) |
| `rfc7748_x25519.txt` | RFC 7748 §5.2 (two function vectors, the iterated test after 1 and 1,000 iterations) and §6.1 (Alice and Bob) |
| `rfc8032_ed25519.txt` | RFC 8032 §7.1 (TEST 1, 2, 3, 1024 and SHA(abc)) |
| `rfc8439_chacha20_poly1305.txt` | RFC 8439 §2.8.2 and Appendix A.5; RFC 9001 Appendix A.5 (ChaCha20-Poly1305 packet protection) |
| `sn_mask.txt` | Record number masks: RFC 9001 Appendix A.2, A.3 and A.5 (QUIC header protection is the same construction as RFC 9147 §4.2.3); FIPS 197 Appendix C.1 and C.3 (AES-128 and AES-256 of one block); RFC 8439 §2.3.2 (the ChaCha20 block function with counter 1) |

The RFC texts were downloaded from <https://www.rfc-editor.org/> on
2026-12-09. `rfc7748_x25519.txt`, `sn_mask.txt` and the RFC 9001 record of
`rfc8439_chacha20_poly1305.txt` were transcribed by hand; the others were
extracted by `../tools/convert.py`.

Licence: RFCs are published under the IETF Trust Legal Provisions (TLP),
which allow RFCs to be reproduced and code components to be used under the
Revised BSD licence (TLP §4). The files here hold only the test values
(keys, inputs, outputs), with the RFC and section named in each file, as
test suites commonly do. FIPS 197 is a work of the US government (not
subject to copyright in the US).
