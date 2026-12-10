# Changelog

All notable changes to `dtls13-crypto` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Changed

- `KxPending::agree(&self, peer_share)` (required): completes the key
  exchange and keeps the private key, so that the same key pair can be
  completed again with another value. `finish` is now a provided method
  that calls it. Implementations of `KxPending` implement `agree` instead
  of `finish`. The DTLS 1.2 server needs it: its ClientKeyExchange comes
  unprotected and may be forged (docs/DESIGN.md §3.12, "As implemented
  (M11)").

### Added

- The provider traits: `CryptoProvider`; AEAD (`AeadAlgorithm`, `AeadKey`)
  for AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 with their usage limits
  (RFC 8446 §5.5, RFC 9147 §4.5.3), keyed by sequence number: the key holds
  its IV (`NonceMode`, the TLS 1.3 XOR form or the DTLS 1.2 AES-GCM salt
  form) and refuses to seal a sequence number twice (`SealCounter`); the DTLS 1.3 record number mask
  (`SnMaskAlgorithm`, `SnMaskKey`, RFC 9147 §4.2.3); hashes, HMAC and HKDF
  with SHA-256 and SHA-384; key exchange (`KxGroup`, `KxPending`) and ML-KEM
  (`Kem`, `KemDecapsulationKey`); signatures (`SignatureVerifier`,
  `SigningKey`) for ECDSA P-256/SHA-256, ECDSA P-384/SHA-384 and Ed25519;
  random numbers and constant-time comparison.
- `SignatureVerifier::verify_dtls12` (default: `verify`): DTLS 1.2 ECDSA
  code points name the hash only, so the curve comes from the key (RFC 8446
  §4.2.3, RFC 5246 §7.4.1.4.1); the aws-lc-rs provider verifies P-256 and
  P-384 keys with SHA-256 and SHA-384 either way. `ecdsa_scheme_of_key`.
- `Tls13Suite` and `Tls12Suite`, which bundle the primitives of a cipher
  suite and check them against the code point.
- `X25519MlKem768`, the RFC 10024 hybrid group built from any provider's
  ML-KEM-768 and X25519, with the FIPS 203 §7.2 encapsulation key check
  (`check_encapsulation_key`) run by the server whatever the provider does.
- Input checks shared by providers: `check_ecdhe_share` (share length and
  uncompressed point form, RFC 8446 §4.2.8.2), `check_x25519_shared_secret`
  (the all-zero result, RFC 8446 §7.4.2), `check_expand` (the HKDF limits
  of RFC 5869) and `check_signature_public_key` (uncompressed ECDSA keys;
  canonical Ed25519 keys not of small order).
- Secret containers `Secret`, `Tag` and `SharedSecret`, wiped on drop and
  never printed; `HashOutput` for public hash values.
- Typed errors `CryptoError` and `KxError` that map to the alerts RFC 8446
  and RFC 10024 require.
- The aws-lc-rs provider (`aws_lc_rs`, feature `aws-lc-rs`, on by default).
- The provider conformance suite (`conformance`, feature `conformance`)
  with known-answer vectors from NIST CAVP and ACVP, RFC 4231, 5869, 7748,
  8032, 8439 and 9001, FIPS 197 and Project Wycheproof.
