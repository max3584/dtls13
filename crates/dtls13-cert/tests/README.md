# Tests of dtls13-cert

| Test | What it checks | Against |
|---|---|---|
| `src/*.rs` (unit) | Strict DER lengths (short and long form, non-minimal, indefinite, truncated), key usage bits, the scheme of each certificate signature algorithm given the issuer's key, the scheme of each key type, the layout of the signed content, error dispositions | X.690 §10.1; RFC 5280 §4.2.1.3; RFC 8446 §4.2.3, §4.4.3 |
| `x509.rs` | `CertInfo` on every fixture (key type, signature algorithm, self-issued, names and keys inside the DER), public keys equal to OpenSSL's private keys, issuer and subject chaining up, the digitalSignature bit, every truncation of 13 certificates refused, trailing data, changed tags, single-byte changes, inner and outer algorithms that differ | RFC 5280 §4.1, §4.1.1.2, §4.2.1.3; OpenSSL 3.5.7 |
| `server.rs` | `CertifiedKey` for each key type, from PKCS #8 and SEC 1; mismatched key and certificate (other key, other type, wrong chain order); key usage without digitalSignature; RSA refused; empty and malformed chains; the Certificate bodies of both versions decoded by the codec; the key's scheme must be offered (and GREASE ignored); the DTLS 1.2 curve in supported_groups; signature_algorithms_cert and the fallback chain; the issuer's curve only in DTLS 1.3; a SHA-1 chain only when its own legacy scheme is advertised; certificate_authorities as a preference; `choose_key`, `StaticCertResolver` and `SniCertResolver` (case, trailing dot, wildcard SAN, default, unknown names, IP addresses, duplicates) | RFC 8446 §4.2.3, §4.2.4, §4.4.2, §4.4.2.2; RFC 8422 §5.3; RFC 5246 §7.4.1.4.1, §7.4.2; RFC 6066 §3 |
| `signatures.rs` | The content of RFC 8446 §4.4.3's example byte for byte; the RFC 8448 §3 server CertificateVerify (rsa_pss_rsae_sha256) checked by EMSA-PSS-VERIFY against our content; OpenSSL's Ed25519 signatures reproduced byte for byte and its ECDSA signatures verified; sign then verify for every key, side, hash length and version, with bit flips; DTLS 1.2 ECDSA signatures with the other hash (OpenSSL: P-384 with SHA-256, P-256 with SHA-384) accepted in DTLS 1.2 and refused in DTLS 1.3; keys whose key usage lacks digitalSignature; scheme not offered, not the key's, RSA and SHA-1 schemes; an Ed25519 client in DTLS 1.2; the usable schemes per version; `select_scheme`; dimpl's DTLS 1.2 ServerKeyExchange signature verified over our content | RFC 8446 §4.2.3, §4.4.3; RFC 8448 §3; RFC 8017 §9.1.2; RFC 8422 §5.1.3, §5.4, §5.8; dimpl 0.9.0; OpenSSL 3.5.7 |
| `webpki.rs` | Valid chains (P-256, P-384 through an intermediate, Ed25519, no EKU, extra intermediates); validity at the caller's time, at and one second past notBefore and notAfter; unknown issuers and missing intermediates; wrong EKU; key usage without digitalSignature (keyAgreement, keyCertSign); name constraints; RSA client keys and RSA CAs, and an extra chain algorithm for an RSA CA; CRLs (revoked, unknown status refused or allowed, end-entity only, expired list ignored or enforced); malformed certificates, a broken chain signature, a CA as end entity; builder options and refused configurations; the client's CertificateVerify for every key type in both versions; sharing across threads | RFC 5280 §4.1.2.5, §4.2.1.10, §4.2.1.12, §5; RFC 8446 §4.4.2.4, §4.4.3, §6.2; docs/DESIGN.md §2, §9.1 |
| `server_verify.rs` | M13, the client's side: `WebPkiServerVerifier` with valid chains and names (DNS names without case, a wildcard for one label only, no EKU), wrong names, an IP address against DNS names, a certificate named only by its common name (refused), IP address names (v4 and v6) and the DNS name beside them; a client certificate as the server's (id-kp-clientAuth), unknown issuers and a missing intermediate, keyAgreement only; validity at the caller's time; an ECDSA server under an RSA root, with and without an extra chain algorithm; CRLs (not listed, unknown status refused or allowed, expired list enforced); configuration errors; RSA server keys refused; the server's CertificateVerify for every key type (the client's context string does not verify, a scheme that does not fit the key); `danger::AcceptAnyServerCert` skips chain, name and time but not the signature | RFC 5280 §4.2.1.6, §4.2.1.12, §5; RFC 6125 §6.4.3; RFC 8446 §4.4.2.2, §4.4.3 |
| `errors.rs` | The alert and disposition of every `CertError` and `ConfigError`, certificate_required as handshake_failure in DTLS 1.2 | RFC 8446 §6.2; RFC 5246 §7.4.6 |
| `properties.rs` | proptest: arbitrary bytes and mutated certificates (changed, cut and inserted bytes) never panic the DER reader and what it reads lies inside the input; `select_scheme` returns the first common usable scheme of ours; the content layout; a signature over one transcript hash verifies over no other | RFC 8446 §4.2.3, §4.4.3 |

## Fixtures

`fixtures/` is a test PKI made by `fixtures/generate.sh` with the OpenSSL
3.5.7 command-line tool (Apache-2.0) of the build host, on 2026-12-09 (it needs OpenSSL 3.4 or later). Every
key type is named explicitly (`genpkey -algorithm EC -pkeyopt
ec_paramgen_curve:P-256`, `P-384`, `ED25519`, `RSA` with 2048 bits), and so is
every digest. Validity is 2026-01-01 to 2126-01-01: the tests pass their own
time to the verifier, so nothing expires. The private keys of the roots and
intermediates are deleted; the leaves' keys are kept (`*.key.der`, PKCS #8;
`server-p256.sec1.der`, SEC 1). They are test keys and protect nothing.
The `names-*` fixtures (M13, the server name checks of the client) come
from `fixtures/generate-names.sh`, made the same way on 2026-12-11 with a
root of their own (`names-root`): `names-ip` (IP address names 127.0.0.1
and ::1, and DNS:ip.test), `names-cn-only` (CN=localhost, no
subjectAltName), `names-client-only` (id-kp-clientAuth only) and
`names-no-eku`, so that the fixtures above stay as they were.

| Files | What |
|---|---|
| `root-p256`, `root-p384`, `root-ed25519`, `root-rsa`, `root-untrusted` | Self-signed roots (`root-untrusted` is never trusted) |
| `inter-p384` | P-384 intermediate under `root-p384`, pathlen 0 |
| `inter-nc` | P-256 intermediate under `root-p256` with nameConstraints permitted DNS:allowed.test |
| `server-p256`, `server-p384` (under `inter-p384`), `server-ed25519` | Server certificates: digitalSignature, serverAuth, SAN localhost, server.test, *.wild.test |
| `server-p256-sha1` | Signed with ecdsa-with-SHA1 |
| `server-p256-rsaca` | Signed by `root-rsa` (sha256WithRSAEncryption) |
| `server-nods` | Key usage keyAgreement only |
| `server-p256-p384sha256` | P-256 under `inter-p384`, signed with SHA-256 |
| `client-p256`, `client-p384` (under `inter-p384`), `client-ed25519` | Client certificates: digitalSignature, clientAuth |
| `client-serverauth`, `client-noeku` | EKU serverAuth only; no EKU |
| `client-keyagreement`, `client-certsign` | Key usage keyAgreement only; keyCertSign only (CA:false); both with clientAuth |
| `client-revoked` | Revoked in `crl-root-p256.der` |
| `client-nc-ok`, `client-nc-bad` | Under `inter-nc`, SAN a.allowed.test and other.test |
| `client-untrusted` | Under `root-untrusted` |
| `client-rsa`, `client-by-rsa` | An RSA key under `root-p256`; a P-256 key under `root-rsa` |
| `crl-root-p256.der`, `crl-root-p256-expired.der` | CRLs of `root-p256`: revoking `client-revoked` until 2126; revoking nothing, nextUpdate 2026-06-01 |
| `dtls12-messages.bin`, `dtls12-p384-sha256.sig`, `dtls12-p256-sha384.sig` | DTLS 1.2 signatures by OpenSSL with the hash the key's curve does not name |
| `cv-server-hash01.content` | The RFC 8446 §4.4.3 example content, built by the script with `printf` |
| `cv-*.sig` | OpenSSL's signatures over the CertificateVerify content (server or client, hash 32 x 0x01 or 48 x 0x02): Ed25519 with `pkeyutl -rawin`, ECDSA with `dgst -sha256` / `-sha384` |

## Vectors

`vectors/rfc8448_s3_pss.txt` holds the RSA "encoded message" of the RFC
8448 §3 server CertificateVerify, derived by `vectors/tools/rfc8448_pss.py`
(RSAVP1 with Python integers) from dtls13-keys' extract of the RFC
(`../dtls13-keys/tests/vectors/rfc8448_s3.txt`). The test runs
EMSA-PSS-VERIFY on it. `signatures.rs` also reads dtls13-codec's dimpl 0.9.0
DTLS 1.2 capture (`../dtls13-codec/tests/vectors/`, see the README there).

The fuzz targets `cert_parse` and `cert_verify` are in `fuzz/` (seeds in
`fuzz/seeds/`).
