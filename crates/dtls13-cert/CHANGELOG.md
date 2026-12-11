# Changelog

All notable changes to `dtls13-cert` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- (M13) `ServerCertVerifier` and `ServerCertVerified` (the client's side):
  the server's chain for a `ServerName` (DNS name or IP address), its
  signature, and the schemes the client offers. `WebPkiServerVerifier`
  (feature `webpki`): rustls-webpki path building with id-kp-serverAuth,
  the name check (DNS names with wildcards, IP address names, never the
  common name), optional CRLs, extra chain algorithms for RSA CAs; the
  server's key must be ECDSA P-256, ECDSA P-384 or Ed25519.
  `danger::AcceptAnyServerCert` accepts any chain and name but checks the
  server's signature. New fixtures for the name checks
  (`tests/fixtures/generate-names.sh`).
- `CertifiedKey`: a certificate chain with the key of its end-entity
  certificate (ECDSA P-256, ECDSA P-384 or Ed25519; RSA is refused), loaded
  through the crypto provider from PKCS #8 or SEC 1, checked against the
  certificate (same public key and scheme, digitalSignature allowed, RFC
  8446 §4.4.2.2), with the Certificate message bodies of DTLS 1.3 and DTLS
  1.2 encoded once and shared. `suitability` says whether it fits a
  ClientHello (`ClientHelloInfo`): the CertificateVerify scheme offered in
  signature_algorithms, the DTLS 1.2 curve in supported_groups (RFC 8422
  §5.3), the chain's signatures against signature_algorithms_cert (or
  signature_algorithms) with the fallback chain of RFC 8446 §4.4.2.2 and
  no unadvertised SHA-1, and certificate_authorities as a preference.
- `ResolvesServerCert`, with `StaticCertResolver`, `SniCertResolver` (by
  server name, case-insensitive, with a default; names checked against the
  certificates with the `webpki` feature) and `choose_key`.
- Handshake signatures: `tls13_signed_content` (64 x 0x20, the context
  string of the server or the client, 0x00, the transcript hash; RFC 8446
  §4.4.3), `dtls12_server_key_exchange_content` (RFC 8422 §5.4),
  `CertifiedKey::sign` and `sign_certificate_verify`, `verify_signature`
  (scheme offered, usable in the version and fitting the certificate's key,
  key usage allowing digitalSignature; then the signature; in DTLS 1.2 the
  ECDSA values name only the hash and fit any P-256 or P-384 key), `usable_for_handshake` (no SHA-1, MD5, SHA-224 or
  DSA; no RSASSA-PKCS1-v1_5 in DTLS 1.3) and `select_scheme`.
- `ClientCertVerifier` (whether to request a client certificate, whether it
  is mandatory, CA hints, chain and CertificateVerify verification) and,
  behind the default feature `webpki`, `WebPkiClientVerifier` on
  rustls-webpki 0.103: path building to the trust anchors, validity at a
  time the caller passes in, id-kp-clientAuth, digitalSignature in the
  client's key usage, name and basic constraints,
  optional CRLs (depth, unknown status and expiry policies), chain
  signatures checked by the crypto provider (ECDSA P-256 / SHA-256, ECDSA
  P-384 / SHA-384, Ed25519) plus optional extra algorithms for CAs.
- `CertInfo`: the key type, public key, signature algorithm, issuer,
  subject and key usage of a DER certificate, read strictly without
  validation.
- `CertError` with a `Disposition` (fatal or refused) and the alert of RFC
  8446 §6.2 for each kind (`alert_for` gives handshake_failure instead of
  certificate_required in DTLS 1.2); `ConfigError` for configuration
  mistakes.
