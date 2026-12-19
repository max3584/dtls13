# dtls13 design

Status: being implemented, milestone by milestone (§10). Where the code
differs from the plan, the section has an "As implemented" note.

This document describes how the dtls13 crates are split, what each one does,
the API a user drives, the security rules, and how everything is tested. It is
written from the specifications. Section numbers were checked against the RFC
texts on rfc-editor.org (fetched on 2026-12-09). Anything not checked is marked
**to verify**.

## Contents

1. [Specifications](#1-specifications)
2. [Scope and non-goals for the first milestone](#2-scope-and-non-goals-for-the-first-milestone)
3. [Crate layout](#3-crate-layout)
4. [The sans-I/O API](#4-the-sans-io-api)
5. [Security design](#5-security-design)
6. [Certificates](#6-certificates)
7. [Hybrid ML-KEM key exchange](#7-hybrid-ml-kem-key-exchange)
8. [Library hygiene](#8-library-hygiene)
9. [Test plan](#9-test-plan)
10. [Milestones](#10-milestones)
11. [Decisions](#11-decisions)
12. [Things not verified](#12-things-not-verified)

---

## 1. Specifications

| Spec | What we take from it |
|---|---|
| [RFC 9147] DTLS 1.3 | Record layer, handshake framing, ACKs, key updates, timers |
| [RFC 8446] TLS 1.3 | Handshake messages, key schedule, alerts (RFC 9147 refers to it as [TLS13]) |
| [RFC 9846] TLS 1.3 (July 2026) | Obsoletes RFC 8446, 5246, 7627 and 8422; renumbers the handshake sections (table below) |
| [RFC 6347] DTLS 1.2 | Record layer, HelloVerifyRequest, fragmentation, timers |
| [RFC 5246] TLS 1.2 | PRF, key block, handshake messages |
| [RFC 7627] Extended master secret | Session hash for DTLS 1.2 (renamed "extended_main_secret" by RFC 9846) |
| [RFC 8422] ECC for TLS 1.2 | ECDHE_ECDSA, Ed25519 in TLS 1.2, ServerKeyExchange |
| [RFC 5289], [RFC 7905] | The DTLS 1.2 AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) |
| [RFC 6066] §3 | server_name (SNI) |
| [RFC 7301] §3.1 | ALPN |
| [RFC 8449] §4 | record_size_limit (extension 28) |
| [RFC 10024] | X25519MLKEM768 and the other hybrid groups. This was draft-ietf-tls-ecdhe-mlkem; it was published as RFC 10024 in August 2026 |
| [RFC 9954] | Hybrid key exchange construction in TLS 1.3 (Informational; the framework RFC 10024 builds on) |
| [RFC 9146], RFC 9147 §9 | Connection IDs (not in the first milestone) |
| [RFC 8448] | TLS 1.3 example handshakes (test vectors) |
| [RFC 8701] | GREASE (the server must ignore unknown values) |
| [RFC 9325] | Recommendations for TLS and DTLS (BCP 195) |

**Which TLS 1.3 RFC we cite.** RFC 9147 normatively references RFC 8446, and
the reference implementations and test vectors (RFC 8448) use RFC 8446's
section numbers. This document therefore cites RFC 8446 sections. RFC 9846 is
the current TLS 1.3 specification and the code must follow it where it differs
(for example, the new TLS 1.2 requirements in RFC 9846 §9.3, and the
"extended_main_secret" naming). Code comments cite both when they differ. The
handshake sections moved:

| Topic | RFC 8446 | RFC 9846 |
|---|---|---|
| ClientHello | §4.1.2 | §4.2.2 |
| ServerHello, downgrade sentinels | §4.1.3 | §4.2.3 |
| HelloRetryRequest | §4.1.4 | §4.2.4 |
| supported_versions | §4.2.1 | §4.3.1 |
| cookie | §4.2.2 | §4.3.2 |
| signature_algorithms | §4.2.3 | §4.3.3 |
| supported_groups | §4.2.7 | §4.3.7 |
| key_share | §4.2.8 | §4.3.8 |
| CertificateRequest | §4.3.2 | §4.4.2 |
| Transcript hash | §4.4.1 | §4.1 |
| Certificate / CertificateVerify / Finished | §4.4.2 / §4.4.3 / §4.4.4 | §4.5.1 / §4.5.2 / §4.5.3 |
| KeyUpdate | §4.6.3 | §4.7.3 |
| Limits on key usage | §5.5 | §5.5 |
| Alerts | §6 | §6 |
| Key schedule / traffic keys / ECDHE | §7.1 / §7.3 / §7.4.2 | §7.1 / §7.3 / §7.4.2 |

### Code points used in this document

| Name | Value | Source |
|---|---|---|
| DTLS 1.3 (supported_versions) | 0xfefc | RFC 9147 §5.3 |
| DTLS 1.2 (wire and supported_versions) | 0xfefd | RFC 9147 §5.3, RFC 6347 |
| X25519MLKEM768 | 4588 (0x11EC), DTLS-OK Y | RFC 10024 §7.1 |
| SecP256r1MLKEM768 | 4587 (0x11EB), DTLS-OK Y | RFC 10024 §7.2 |
| SecP384r1MLKEM1024 | 4589 (0x11ED), DTLS-OK Y | RFC 10024 §7.3 |
| x25519 / secp256r1 / secp384r1 | 0x001D / 0x0017 / 0x0018 | RFC 8446 §4.2.7 |
| ecdsa_secp256r1_sha256 / ecdsa_secp384r1_sha384 / ed25519 | 0x0403 / 0x0503 / 0x0807 | RFC 8446 §4.2.3 |
| TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 | 0x1301 / 0x1302 / 0x1303 | RFC 8446 Appendix B.4 |
| TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 / _AES_256_GCM_SHA384 | 0xC02B / 0xC02C | RFC 5289 |
| TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 | 0xCCA9 | RFC 7905 |
| supported_versions / cookie / key_share | 43 / 44 / 51 | RFC 8446 §4.2 |
| extended_master_secret | 23 (0x0017) | RFC 7627 §5.1 |
| record_size_limit | 28 | RFC 8449 §7 |
| application_layer_protocol_negotiation | 16 | RFC 7301 §3.1 |
| Content type ack | 26 | RFC 9147 §4.1, §7 |
| Downgrade sentinel (TLS 1.2 negotiated) | 44 4F 57 4E 47 52 44 01 | RFC 8446 §4.1.3 |

The obsolete pre-standard code points X25519Kyber768Draft00 (25497) and
SecP256r1Kyber768Draft00 (25498) are not supported (RFC 10024 §7.4).

---

## 2. Scope and non-goals for the first milestone

### In scope (in this order)

1. **Server-side DTLS 1.3** (RFC 9147) with certificate authentication:
   - cipher suites TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and
     TLS_CHACHA20_POLY1305_SHA256;
   - key exchange X25519MLKEM768, X25519, secp256r1 and secp384r1;
   - server keys ECDSA P-256, ECDSA P-384 and Ed25519;
   - optional client certificates;
   - stateless HelloRetryRequest cookie before any per-client state;
   - SNI, ALPN, KeyUpdate, ACKs, close_notify.
2. **Server-side DTLS 1.2** (RFC 6347) for compatibility:
   - ECDHE_ECDSA with AEAD only (0xC02B, 0xC02C, 0xCCA9), with ECDSA or
     Ed25519 certificates (RFC 8422 §5.1.3);
   - extended master secret required by default (RFC 7627);
   - stateless HelloVerifyRequest cookie;
   - downgrade protection when 1.3 is also enabled (RFC 8446 §4.1.3).
3. **Client side** (both versions), for re-encryption towards a backend. It
   reuses the same crates; only the state machine is new.

### Non-goals for now

| Feature | Decision |
|---|---|
| DTLS 1.0 | Never. RFC 8996 deprecates it. |
| RSA (key exchange and signatures) | Not planned. ECDSA and Ed25519 cover rproxy's needs and avoid RSA's padding-oracle history. Could be revisited (RSA-PSS signatures only) if a user needs it. |
| PSK, session resumption, 0-RTT | Not planned for the first milestone. 0-RTT replay is harder over datagrams; resumption can come later (RFC 8446 §4.6.1, §2.2) if handshake cost matters. |
| Renegotiation (1.2) | Never. A ClientHello or HelloRequest on an established 1.2 connection is refused with a no_renegotiation warning alert and otherwise ignored. |
| Compression | Never. Only the null compression method is accepted. |
| CBC and stream cipher suites (1.2) | Never. AEAD only. |
| TLS_AES_128_CCM_8_SHA256 | Never: RFC 9147 §4.5.3 forbids it in DTLS without extra forgery protection. TLS_AES_128_CCM_SHA256 may come later if a user needs it. |
| Connection ID (RFC 9146 for 1.2, RFC 9147 §9 for 1.3) | **Planned later**, after the client side. It lets a session survive NAT rebinding. The record codec reserves room for it now (the C bit of the unified header, content type 25 in 1.2), and the API in §4 keeps the demultiplexing key opaque so a CID can replace the address. |
| Heartbeat (RFC 6520) | Not planned. |
| Certificate compression (RFC 8879), raw public keys (RFC 7250) | Maybe later; both reduce flight size (RFC 9147 §5.8.3). |
| Post-handshake client authentication | Not planned. |

---

## 3. Crate layout

**Since M14 one crate.** The owner decided on 2026-12-13 (§11) to publish
one crate, `dtls13`, with the parts below as its modules, instead of a family
of crates. The sections keep the names the parts had as crates
(`dtls13-codec` and so on), because the history of each part (its "As
implemented" notes) refers to them; read `dtls13-<part>` as the module
`dtls13::<part>` (`dtls13-handshake` is the private module `handshake`,
public as `dtls13::server` and `dtls13::client`). §3.1 and §3.3 describe the
layout as it is now, §3.13 "As implemented (M14)" what changed.

### 3.1 Names and publishing

**One published crate (M14).** `dtls13` is the only crate that is
published to crates.io, as an ordinary dependency for any project; its name
is final. The first release is 0.1.0. The parts of the protocol are public
modules of it, chosen with cargo features (§3.13). `dtls13-sim` stays a
workspace crate for the tests and is not published; `interop/` and `fuzz/`
are workspaces of their own and are not published either.

| Module | Responsibility | Was the crate |
|---|---|---|
| `dtls13::codec` | Wire formats: records, handshake messages, extensions | `dtls13-codec` |
| `dtls13::crypto` | The crypto provider traits; the aws-lc-rs provider | `dtls13-crypto` |
| `dtls13::record` | Record protection, epochs, sequence numbers, replay window, AEAD limits | `dtls13-record` |
| `dtls13::fragment` | Handshake fragmentation, reassembly, flights, retransmission timer, ACK bookkeeping | `dtls13-fragment` |
| `dtls13::cookie` | Stateless cookies | `dtls13-cookie` |
| `dtls13::keys` | TLS 1.3 key schedule (with the DTLS label prefix), DTLS 1.2 PRF, transcript hash | `dtls13-keys` |
| `dtls13::cert` | Certificate selection and verification traits; webpki verifier | `dtls13-cert` |
| `dtls13::server`, `dtls13::client` | Sans-I/O state machines, the stateless acceptor, connections (the private module `handshake`) | `dtls13-handshake` |

The rest of this section, up to the end of the table, is the plan of
2026-12-09 for a family of crates, kept for the record; superseded by the
decision of 2026-12-13 (§11).

All crates are meant to be published to crates.io and used as ordinary
dependencies by any project. (Superseded in M14: only `dtls13` is
published, from 0.1.0.)

Name check on crates.io (API `https://crates.io/api/v1/crates/<name>`,
2026-12-09): `dtls13`, `dtls-codec`, `dtls-record`, `dtls-fragment`,
`dtls-cookie`, `dtls-keys`, `dtls-handshake` and every `dtls13-*` name below
were all free.

**Decision: use the `dtls13-` prefix for every crate.** The short `dtls-*`
names are free, but they would claim a generic namespace that other DTLS
projects may reasonably want, and they would not show which project a crate
belongs to. A common prefix matching the facade crate `dtls13` makes the family
obvious on crates.io and in `Cargo.lock`. The crates also implement DTLS 1.2;
the prefix is the project name, not a version limit.

| Crate | Responsibility | Published |
|---|---|---|
| `dtls13-codec` | Wire formats: records, handshake messages, extensions | yes |
| `dtls13-crypto` | The crypto provider traits; the aws-lc-rs provider | yes |
| `dtls13-record` | Record protection, epochs, sequence numbers, replay window, AEAD limits | yes |
| `dtls13-fragment` | Handshake fragmentation, reassembly, flights, retransmission timer, ACK bookkeeping | yes |
| `dtls13-cookie` | Stateless cookies | yes |
| `dtls13-keys` | TLS 1.3 key schedule (with the DTLS label prefix), DTLS 1.2 PRF, transcript hash | yes |
| `dtls13-cert` | Certificate selection and verification traits; webpki verifier | yes |
| `dtls13-handshake` | Sans-I/O state machines, the stateless acceptor, connections | yes |
| `dtls13` | Facade: re-exports behind cargo features | yes |
| `dtls13-tokio` | Optional tokio adapter (later, separate) | later |
| `dtls13-sim` | Deterministic network simulator for tests | maybe (useful to users testing their own code) |
| `interop/` | Interop harness against other implementations | no (separate workspace) |

### 3.2 Changes from the README's crate list, and why

- **`dtls13-crypto` is added.** The crypto provider must be pluggable
  (aws-lc-rs by default, room for ring or RustCrypto). If each protocol crate
  called aws-lc-rs directly, swapping providers would touch every crate. One
  small crate of traits keeps aws-lc-rs out of `dtls13-codec` and
  `dtls13-fragment` entirely and behind a feature everywhere else.
- **`dtls13-cert` is added.** Certificate selection and client-certificate
  verification are traits with a default built on rustls-webpki. Keeping them
  apart means users of the codec or the record layer (sniffers, proxies) never
  pull in a PKI stack, and users with their own PKI replace only this piece.
- **No separate endpoint crate.** The acceptor lives in `dtls13-handshake`
  because it builds HelloRetryRequest and HelloVerifyRequest messages and hands
  over to the server state machine (see §4).

### 3.3 Dependency graph

**Since M14** the graph is between the modules of `dtls13` (each module
uses only the modules below it; `crate::<module>` paths, no cycles):

```
server, client ─> handshake (private; built with `server` or `client`)
handshake ──────> codec, crypto, record, fragment, cookie, keys, cert
record ─────────> codec, crypto, keys
keys ───────────> codec, crypto
cert ───────────> codec, crypto       (+ optional rustls-webpki, feature `webpki`)
cookie ─────────> codec, crypto
fragment ───────> codec
crypto ─────────> codec               (+ optional aws-lc-rs, feature `aws-lc-rs`)
codec ──────────> (nothing)
```

`dtls13-sim` depends on nothing and is a dev-dependency of `dtls13`. The
levels and the longest path below are the same as before, without the
facade. External dependencies: `zeroize`, `rustls-pki-types`, and
optionally `aws-lc-rs` and `rustls-webpki`. The graph of crates as it was
until M13:

Arrows point from a crate to the workspace crates it depends on.

```
dtls13 (facade) ──> dtls13-handshake
dtls13-handshake ─> dtls13-codec, dtls13-crypto, dtls13-record, dtls13-fragment,
                    dtls13-cookie, dtls13-keys, dtls13-cert
dtls13-sim ───────> (nothing; a dev-dependency of dtls13-handshake)   (M8)
dtls13-record ────> dtls13-codec, dtls13-crypto, dtls13-keys   (M5: see §3.7)
dtls13-keys ──────> dtls13-codec, dtls13-crypto
dtls13-cert ──────> dtls13-codec, dtls13-crypto       (+ optional rustls-webpki)
dtls13-cookie ────> dtls13-codec, dtls13-crypto       (M7: see §3.9)
dtls13-fragment ──> dtls13-codec
dtls13-crypto ────> dtls13-codec                      (+ optional aws-lc-rs)
dtls13-codec ─────> (nothing)
```

Levels: codec (0); crypto, fragment (1); keys, cookie, cert (2); record
(3); handshake (4); facade (5).

The longest path is facade, handshake, record, keys, crypto, codec: five
edges. (Until M5 the record layer was planned at level 2, beside keys; it
takes the key types of `dtls13-keys` by value, see §3.7, "As
implemented".) No
crate depends on a crate at its own level. External dependencies, all
permissively licensed: `aws-lc-rs` (optional, default), `rustls-webpki` and
`rustls-pki-types` (in `dtls13-cert`), `zeroize`. No tokio, no async runtime,
no `log` in the core (events are returned to the user instead).

### 3.4 Conventions for every crate

- **No panics on input.** Every length and index from the network is checked.
  `clippy::indexing_slicing`, `clippy::unwrap_used`, `clippy::expect_used`
  and `clippy::arithmetic_side_effects` are denied in non-test code of the
  parsing crates (codec, record, fragment).
- **No unbounded allocation.** Anything that grows takes a limit from its
  configuration and refuses input past it.
- **Errors** are crate-specific enums, `#[non_exhaustive]`, implementing
  `std::error::Error` and `Display`, `Clone`, `PartialEq`. Errors that come
  from the peer can say which alert they map to (`fn alert(&self) ->
  Option<AlertDescription>`). Errors never carry secret material.
- **Pure versus stateful** is stated per crate below. Pure means no interior
  state between calls: same input, same output.
- `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` everywhere.

### 3.5 `dtls13-codec`

**Responsibility.** Parse and serialize every structure on the wire, with no
cryptography and no protocol state. Decoding borrows from the input (no
allocation); encoding writes into a caller-supplied buffer.

**Pure or stateful.** Pure.

**Implements.**

- RFC 9147 §4 (DTLSPlaintext, DTLSCiphertext, the unified header, Figure 2 to
  4), §4.1 (demultiplexing by the first byte), §5.2 (DTLSHandshake header:
  message_seq, fragment_offset, fragment_length), §5.3 (ClientHello rules:
  legacy_version, legacy_cookie), §5.4, §7 (ACK message), Appendix A.
- RFC 8446 §4.1.2 to §4.1.4, §4.2 (extensions: supported_versions, cookie,
  signature_algorithms, signature_algorithms_cert, supported_groups,
  key_share, certificate_authorities), §4.3.1 (EncryptedExtensions), §4.3.2,
  §4.4.2 to §4.4.4, §4.6.3, §5.2 (TLSInnerPlaintext padding), §6 (alerts),
  Appendix B.
- RFC 6347 §4.1 (record layer), §4.2.1 (HelloVerifyRequest and the
  ClientHello cookie field), §4.2.2, §4.3.
- RFC 5246 §7.4 (1.2 handshake messages), RFC 8422 §5.1 (supported groups and
  ec_point_formats in 1.2), §5.4 (ServerKeyExchange), §5.7
  (ClientKeyExchange).
- RFC 6066 §3 (server_name), RFC 7301 §3.1 (ALPN), RFC 7627 §5.1 (extended
  master secret), RFC 8449 §4 (record_size_limit).
- RFC 10024 §4.1 and §4.2: the expected key_share lengths per hybrid group
  (1216 / 1120 bytes for X25519MLKEM768) as constants; the content is opaque
  here.

**API sketch.**

```rust
/// Code points are newtypes, not enums, so unknown and GREASE values (RFC 8701)
/// round-trip unchanged.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NamedGroup(pub u16);
impl NamedGroup {
    pub const SECP256R1: Self = Self(0x0017);
    pub const SECP384R1: Self = Self(0x0018);
    pub const X25519: Self = Self(0x001D);
    pub const X25519MLKEM768: Self = Self(0x11EC);
}
pub struct CipherSuite(pub u16);
pub struct SignatureScheme(pub u16);
pub struct ProtocolVersion(pub u16); // DTLS1_2 = 0xfefd, DTLS1_3 = 0xfefc
pub struct ContentType(pub u8);
pub struct HandshakeType(pub u8);
pub struct AlertDescription(pub u8);

pub struct Reader<'a> { /* buf, pos */ }
impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self;
    pub fn u8(&mut self) -> Result<u8, DecodeError>;
    pub fn u16(&mut self) -> Result<u16, DecodeError>;
    pub fn u24(&mut self) -> Result<u32, DecodeError>;
    pub fn u48(&mut self) -> Result<u64, DecodeError>;
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError>;
    /// A length-prefixed sub-reader (`opaque x<lo..hi>`), with bounds checked.
    pub fn sub(&mut self, len_bytes: LenPrefix, lo: usize, hi: usize) -> Result<Reader<'a>, DecodeError>;
    pub fn finish(self) -> Result<(), DecodeError>; // trailing bytes are an error
    pub fn offset(&self) -> usize;
}
pub struct Writer<'a> { /* out: &'a mut [u8], pos */ }
impl<'a> Writer<'a> {
    pub fn new(out: &'a mut [u8]) -> Self;
    pub fn put_u8(&mut self, v: u8) -> Result<(), EncodeError>;
    /// Writes a length placeholder, runs `f`, then fills in the length.
    pub fn sub<F>(&mut self, len_bytes: LenPrefix, f: F) -> Result<(), EncodeError>
    where F: FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>;
    pub fn written(&self) -> usize;
}
pub trait Decode<'a>: Sized { fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError>; }
pub trait Encode { fn encoded_len(&self) -> usize; fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }

/// Records in one datagram (RFC 9147 §4.1 demultiplexing).
pub fn records(datagram: &[u8]) -> Records<'_>; // Iterator<Item = Result<RawRecord<'_>, DecodeError>>
pub enum RawRecord<'a> {
    Plaintext { content_type: ContentType, version: ProtocolVersion, epoch: u16, seq: u64, fragment: &'a [u8] },
    Unified { header: UnifiedHeader<'a>, header_bytes: &'a [u8], body: &'a [u8] }, // DTLS 1.3 ciphertext
}
pub struct UnifiedHeader<'a> { pub cid: Option<&'a [u8]>, pub seq_bits: u8 /* 8 or 16 */, pub seq_masked: u16, pub length_present: bool, pub epoch_low: u8 }

pub struct HandshakeFragment<'a> { pub msg_type: HandshakeType, pub length: u32, pub message_seq: u16, pub fragment_offset: u32, pub fragment: &'a [u8] }
pub fn handshake_fragments(record_body: &[u8]) -> HandshakeFragments<'_>;

pub struct ClientHello<'a> {
    pub legacy_version: ProtocolVersion,
    pub random: &'a [u8; 32],
    pub legacy_session_id: &'a [u8],
    pub cookie: &'a [u8],            // legacy_cookie in 1.3
    pub cipher_suites: U16List<'a>,
    pub compression_methods: &'a [u8],
    pub extensions: Extensions<'a>,  // lazily walked, duplicates rejected
}
pub enum ClientExtension<'a> {
    ServerName(ServerNameList<'a>), SupportedGroups(U16List<'a>), SignatureAlgorithms(U16List<'a>),
    KeyShare(KeyShareList<'a>), SupportedVersions(U16List<'a>), Cookie(&'a [u8]), Alpn(ProtocolNameList<'a>),
    RecordSizeLimit(u16), ExtendedMasterSecret, EcPointFormats(&'a [u8]), Unknown { ext_type: u16, data: &'a [u8] },
}
pub struct ServerHello<'a> { /* also HelloRetryRequest (special random, RFC 8446 §4.1.3) */ }
pub struct HelloVerifyRequest<'a> { pub server_version: ProtocolVersion, pub cookie: &'a [u8] }
pub struct Ack<'a> { pub records: RecordNumbers<'a> } // RFC 9147 §7
// ... EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify,
// Finished, KeyUpdate, ServerKeyExchange, ClientKeyExchange, Alert
```

**Error model.**

```rust
#[non_exhaustive]
pub struct DecodeError { pub kind: DecodeErrorKind, pub offset: usize }
#[non_exhaustive]
pub enum DecodeErrorKind { Truncated, TrailingBytes, LengthOutOfRange { len: usize, lo: usize, hi: usize },
    DuplicateExtension(u16), IllegalValue, UnknownRecordType(u8) }
impl DecodeError { pub fn alert(&self) -> AlertDescription; } // decode_error or illegal_parameter
#[non_exhaustive]
pub enum EncodeError { BufferTooSmall { needed: usize }, TooLong { field: &'static str } }
```

Duplicate extensions are rejected in the codec (RFC 8446 §4.2: "There MUST NOT
be more than one extension of the same type in a given extension block").

As implemented (M1/M2): errors from framing a datagram are a separate
`RecordError` whose `alert()` is always `None`, because invalid records are
dropped silently (RFC 9147 §4.5.2). Encoding refuses what decoding refuses
(spec bounds, duplicates, extensions in a message where they do not belong);
the `Limits` caps apply to decoding only and are receiver policy. Where RFC
9846 relaxed an RFC 8446 bound (CertificateRequest and NewSessionTicket
extensions, both `<0..2^16-1>`), the codec follows RFC 9846.

### 3.6 `dtls13-crypto`

**Responsibility.** The boundary to the cryptographic library. Defines the
traits the protocol crates call and provides the aws-lc-rs implementation
behind the `aws-lc-rs` feature (default). No protocol logic. Secrets are held
in types that zeroize on drop.

**Pure or stateful.** Stateless traits; key objects hold key material only.

**Implements.** No RFC directly. It provides what these sections need: AEAD
(RFC 8446 §5.2, RFC 5288 §3 and RFC 7905 §2 nonces are built by the record
crate), HKDF (RFC 5869), HMAC, record number masks (RFC 9147 §4.2.3, the same
construction as QUIC header protection in RFC 9001 §5.4.3 and §5.4.4), ECDHE
(RFC 8446 §7.4.2), signatures (RFC 8446 §4.2.3), ML-KEM-768 (FIPS 203) and the
hybrid combination (RFC 10024 §4).

**API sketch.**

```rust
pub trait CryptoProvider: Send + Sync + core::fmt::Debug + 'static {
    fn tls13_cipher_suites(&self) -> &[&'static dyn Tls13Suite];
    fn tls12_cipher_suites(&self) -> &[&'static dyn Tls12Suite];
    fn kx_groups(&self) -> &[&'static dyn KxGroup];
    fn hash(&self, alg: HashAlgorithm) -> Option<&'static dyn Hash>;
    fn hmac(&self, alg: HashAlgorithm) -> Option<&'static dyn Hmac>;
    fn signature_verifier(&self) -> &dyn SignatureVerifier;
    fn load_signing_key(&self, key: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, CryptoError>;
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError>;
    /// Compare two byte strings in constant time (Finished, cookie MACs).
    fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool;
}

pub trait Tls13Suite: Send + Sync {
    fn suite(&self) -> CipherSuite;
    fn hash(&self) -> HashAlgorithm;
    fn hkdf(&self) -> &dyn Hkdf;
    fn aead(&self) -> &dyn AeadAlgorithm;
    /// AES-ECB or ChaCha20 mask for record numbers (RFC 9147 §4.2.3).
    fn sn_mask(&self) -> &dyn SnMaskAlgorithm;
    /// Records that may be protected / may fail authentication per key (§5.4).
    fn limits(&self) -> AeadLimits;
}
pub trait AeadAlgorithm: Send + Sync { fn id(&self) -> AeadId; fn new_key(&self, key: &[u8], nonce: NonceMode) -> Result<Box<dyn AeadKey>, CryptoError>; }
/// The key holds its IV and builds each nonce from `seq` (see "As implemented").
pub trait AeadKey: Send + Sync {
    fn seal_in_place(&self, seq: u64, aad: &[u8], buf: &mut [u8], plaintext_len: usize) -> Result<usize, CryptoError>;
    fn open_in_place<'b>(&self, seq: u64, aad: &[u8], buf: &'b mut [u8]) -> Result<&'b mut [u8], CryptoError>;
    fn tag_len(&self) -> usize;
}
pub trait SnMaskAlgorithm: Send + Sync { fn new_key(&self, key: &[u8]) -> Result<Box<dyn SnMaskKey>, CryptoError>; }
pub trait SnMaskKey: Send + Sync { fn mask(&self, sample: &[u8; 16]) -> Result<[u8; 2], CryptoError>; }

pub trait KxGroup: Send + Sync {
    fn name(&self) -> NamedGroup;
    /// Server side: take the client's share, return our share and the shared secret.
    /// Validates lengths, points, the X25519 all-zero result and the ML-KEM
    /// encapsulation key check (RFC 10024 §4.2, §4.3).
    fn accept(&self, client_share: &[u8]) -> Result<(Vec<u8>, SharedSecret), KxError>;
    /// Client side.
    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError>;
}
pub trait KxPending: Send { fn share(&self) -> &[u8]; fn finish(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, KxError>; }

pub trait SigningKey: Send + Sync + core::fmt::Debug {
    fn schemes(&self) -> &[SignatureScheme];
    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
}
pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, scheme: SignatureScheme, spki: &[u8], message: &[u8], sig: &[u8]) -> Result<(), CryptoError>;
}
pub struct SharedSecret(Zeroizing<Vec<u8>>);

#[cfg(feature = "aws-lc-rs")]
pub mod aws_lc_rs { pub fn provider() -> Arc<dyn CryptoProvider>; }
```

The shape follows rustls's `CryptoProvider` (Apache-2.0/MIT/ISC), adapted to
DTLS: the record number mask, the AEAD limits, and the hybrid groups. rustls's
own traits are not reused directly; see open question Q4.

aws-lc-rs coverage (verified in M3 with aws-lc-rs 1.19.0 / aws-lc-sys
0.47.0): AEAD (AES-GCM, ChaCha20-Poly1305), HKDF/HMAC, X25519, P-256 and P-384
ECDH, ECDSA and Ed25519 signing and verification, ML-KEM-768 through
`aws_lc_rs::kem`, and the record number mask through
`aws_lc_rs::aead::quic::HeaderProtectionKey` (the same AES-ECB / ChaCha20
construction; its 5-byte mask covers the 1 or 2 sequence number bytes DTLS
needs). MSRV of aws-lc-rs and aws-lc-sys: 1.71, below ours.

**Error model.** `CryptoError` (opaque: `Unspecified`, `UnsupportedAlgorithm`,
`BadKey`) and `KxError` (`BadShareLength`, `InvalidPublicKey` mapping to
illegal_parameter, `DecapsulationFailed` mapping to internal_error per RFC
10024 §4.2). No error says why an AEAD open failed.

**Other providers.** `ring` has no ML-KEM, so a ring provider would offer the
classical groups only. A RustCrypto provider (the `ml-kem`, `x25519-dalek`,
`p256`, `p384`, `ed25519-dalek`, `aes-gcm` crates) is possible. Both are out
of scope for this project at first, but the traits must not assume aws-lc-rs.

**As implemented (M3).** Differences from the sketch above, and why:

- `Tls13Suite` and `Tls12Suite` are structs built with a `const fn new` from
  the primitives, not traits: a suite is data. `validate()` checks the parts
  against the code point (RFC 8446 Appendix B.4, RFC 5289, RFC 7905).
- `SigningKey` has one `scheme()` and signs with it: each supported key type
  has exactly one TLS 1.3 scheme. It also returns its `public_key()`.
- `SignatureVerifier::verify` takes the raw public key (the content of the
  certificate's subjectPublicKey), as rustls-webpki passes it, not the SPKI.
- `PrivateKeyDer` is a small enum of this crate (PKCS #8 or SEC 1), so the
  crate does not depend on `rustls-pki-types`.
- ML-KEM is its own trait (`Kem`), and the hybrid group `X25519MlKem768`
  lives in this crate, built from any provider's ML-KEM-768 and X25519. The
  share layout, the order of the shared secret and the FIPS 203 §7.2 check
  are therefore the same for every provider, and a deterministic fake checks
  the order.
- `CryptoError` also has `OpenFailed` (every AEAD open failure),
  `BadSignature`, `InvalidLength`, `BufferTooSmall`, `OutputTooLong` and
  `RandomFailed`; `KxError` has `Crypto` for local failures.
- The record number mask returns the two bytes DTLS uses. Records with
  less than 16 bytes of ciphertext are rejected by the record layer before
  a mask is computed (RFC 9147 §4.2.3).
- **AEAD keys take sequence numbers, not nonces** (decided before the
  record crate). A key is created with a `NonceMode` that holds its IV and
  builds every nonce itself: `NonceMode::xor(iv)` gives `iv XOR (0^32 ||
  seq)` (RFC 8446 §5.3; DTLS 1.3 passes the 64-bit record sequence number,
  RFC 9147 §4; DTLS 1.2 ChaCha20-Poly1305 passes `epoch || seq`, RFC 7905
  §2), and `NonceMode::tls12_gcm(salt)` gives `salt || seq` (RFC 5288 §3;
  the sender passes `epoch || seq` and writes it as the explicit nonce, the
  receiver passes the explicit nonce it read). Sealing refuses a sequence
  number that is not greater than every one sealed before with the key
  (`SealCounter`, `CryptoError::SequenceReused`), so the API cannot reuse a
  nonce. There is no raw-nonce API: the known-answer tests reach each
  published nonce through the sequence-number API (an IV equal to the nonce
  with seq 0, an IV pre-XORed with a nonzero seq, and the salt form).
- `CryptoError::SequenceReused` is added for that rule.
- Signature public keys are checked by this crate before the provider
  verifies (`check_signature_public_key`): ECDSA keys must be uncompressed
  points (the same policy as key shares), and Ed25519 keys must be canonical
  and not of small order (§5.6).
- The hybrid group itself checks the X25519 part for the all-zero secret on
  both sides (RFC 10024 §4.3) and requires a 32-byte ML-KEM secret on both
  sides, whatever its components do.
- The provider also returns HKDF per hash (`hkdf(alg)`) and the ML-KEM on its
  own (`kem(alg)`, optional).
- What aws-lc-rs checks: its ECDSA accepts compressed public keys and its
  Ed25519 accepts small-order public keys (both refused by this crate, see
  above). `kem::EncapsulationKey::new` checks only the length;
  AWS-LC runs the FIPS 203 §7.2 modulus check inside encapsulation. The
  provider runs `check_encapsulation_key` first anyway. AWS-LC's ECDH
  accepts compressed points, which RFC 8446 §4.2.8.2 forbids, so the
  provider checks the length and the `04` form itself. AWS-LC refuses an
  all-zero X25519 result; the provider checks it again. AWS-LC does not
  check an imported ML-KEM decapsulation key (FIPS 203 §7.3), which does
  not matter here: decapsulation keys are only generated, never imported.
- (M7) `SignatureVerifier::verify_dtls12` verifies DTLS 1.2 signatures,
  whose ECDSA code points do not bind the curve; its default is `verify`.
  See §3.11, "As implemented (M7)".
- (M11) `KxPending::agree(&self, peer)` completes a key exchange without
  consuming the private key; `finish` became a provided method that calls
  it. The DTLS 1.2 server sends its public value first and may have to
  meet a forged ClientKeyExchange before the genuine one with the same key
  pair (§3.12, "As implemented (M11)"). Implemented by the aws-lc-rs
  ECDHE groups (aws-lc-rs's `agreement::PrivateKey` is reusable) and the
  hybrid group.
- The conformance suite is the module `conformance` behind the feature of
  the same name, with the vector files in `crates/dtls13/vectors/crypto/`
  (each set with its source and licence).

### 3.7 `dtls13-record`

**Responsibility.** Protect and deprotect records; track epochs, sequence
numbers and the replay window; count AEAD usage. Knows nothing about handshake
messages.

**Pure or stateful.** Stateful (`RecordLayer` per connection). The replay window
and sequence number reconstruction are pure functions on small values, tested
alone.

**Implements.**

- DTLS 1.3: RFC 9147 §4 (AEAD additional data is the unified header before
  record number encryption; the nonce uses the 64-bit sequence number without
  the epoch), §4.2.1 (processing guidelines; sequence number and epoch must
  not wrap), §4.2.2 (reconstructing sequence number and epoch), §4.2.3 (record
  number encryption, `sn_key`, records shorter than 16 bytes of ciphertext
  rejected), §4.5.1 (anti-replay; check after deprotection), §4.5.2
  (invalid records are silently discarded), §4.5.3 (AEAD limits), §6.1 (epoch
  values); RFC 8446 §5.2 (TLSInnerPlaintext, padding), §5.3 (per-record
  nonce).
- DTLS 1.2: RFC 6347 §4.1 (epoch and 48-bit sequence number), §4.1.2.6
  (anti-replay), §4.1.2.7 (invalid records); RFC 5246 §6.2.3.3 (AEAD
  additional data), RFC 5288 §3 (AES-GCM explicit nonce), RFC 7905 §2
  (ChaCha20-Poly1305 nonce).
- RFC 8449 §4 (record_size_limit: the largest plaintext we send).

**API sketch.**

```rust
pub struct RecordLayer { /* version, read epochs (current and previous), write epoch, limits */ }
impl RecordLayer {
    pub fn new(version: Version, limits: RecordLimits) -> Self;
    pub fn install_read(&mut self, epoch: u64, keys: EpochKeys);
    pub fn install_write(&mut self, epoch: u64, keys: EpochKeys);
    pub fn retire_read(&mut self, epoch: u64);
    /// Deprotect in place. Returns the plaintext range inside `datagram`.
    pub fn open(&mut self, datagram: &mut [u8], record: RecordSpan) -> Result<Opened, RecordError>;
    /// Protect `payload` into `out`; returns bytes written.
    pub fn seal(&mut self, content_type: ContentType, payload: &[u8], out: &mut [u8]) -> Result<usize, RecordError>;
    /// Plaintext epoch-0 records (ClientHello, ServerHello, HRR, alerts before keys).
    pub fn seal_plaintext(&mut self, content_type: ContentType, payload: &[u8], out: &mut [u8]) -> Result<usize, RecordError>;
    pub fn usage(&self) -> Usage; // sealed and failed-auth counts for the current keys
    pub fn needs_key_update(&self) -> bool;
    pub fn max_plaintext(&self, mtu: usize) -> usize;
}
pub struct Opened { pub content_type: ContentType, pub epoch: u64, pub seq: u64, pub plaintext: core::ops::Range<usize> }
pub struct EpochKeys { /* Box<dyn AeadKey> (holding its IV or salt as a NonceMode), Box<dyn SnMaskKey> (1.3) */ }

/// RFC 4303 §3.4.3 style sliding window, as RFC 9147 §4.5.1 asks.
pub struct ReplayWindow<const BITS: usize = 128> { /* right edge, bitmap */ }
impl<const BITS: usize> ReplayWindow<BITS> {
    pub fn check(&self, seq: u64) -> ReplayCheck; // New, Duplicate, TooOld
    pub fn accept(&mut self, seq: u64);           // only after successful deprotection
}
pub fn reconstruct_seq(next_expected: u64, wire: u16, wire_bits: u8) -> u64; // §4.2.2
```

The record layer passes sequence numbers to the AEAD key, never nonces
(§3.6, "As implemented"): for DTLS 1.3 the 64-bit record sequence number;
for DTLS 1.2 `epoch || seq` when sealing (written as the AES-GCM explicit
nonce) and, when opening, the explicit nonce read from the record (AES-GCM)
or `epoch || seq` (ChaCha20-Poly1305). The key refuses to seal a sequence
number twice, so a bug in the counters cannot reuse a nonce.

**Error model.** `RecordError`: `Undecryptable` (any failure of deprotection,
deliberately not detailed), `Replay`, `UnknownEpoch`, `TooShort`,
`RecordOverflow` (maps to record_overflow), `SequenceExhausted`,
`EpochExhausted`, `AuthFailureLimit` (the connection must close),
`BufferTooSmall`. The handshake layer silently drops records for the first
four, as RFC 9147 §4.5.2 recommends.

**As implemented (M5).** Differences from the sketch above, and why. The
rules were checked against the RFC texts (RFC 9147, 8446, 8449, 6347,
5288, 7905, fetched 2026-12-09) and RFC 9147's errata (below).

- **Two types, `RecordLayer13` and `RecordLayer12`**, instead of one
  `RecordLayer` with a version: the keys they take differ (`WriteKeys` and
  `ReadKeys` per epoch; one `Tls12Keys` for DTLS 1.2's single protected
  epoch), so a version mix-up is a type error, not a runtime one. Both are
  built from their suite (`Tls13Suite`, `Tls12Suite`), which gives the
  AEAD limits and the DTLS 1.2 explicit nonce length.
- **The crate depends on `dtls13-keys`** (§3.3 changed): it takes
  `WriteKeys`, `ReadKeys` and `Tls12Keys` by value. A traffic secret gives
  its sealing keys once (§3.10), so the record layer is the one owner of
  each epoch's sealing key and sequence numbers; accepting a bare
  `Box<dyn AeadKey>` would let a second sealing key in. `OpenKey` cannot
  seal.
- **Sealing takes the epoch** (`seal(epoch, ...)`): RFC 9147 §4.2.1,
  "Implementations MUST send retransmissions of lost messages using the
  same epoch and keying material as the original transmission". The layer
  keeps two write epochs (the current and the previous); installing a
  third drops the oldest. Write epochs are installed in order, and a
  sender refuses epochs past `2^48 - 1` (RFC 9147 §8: "sending
  implementations MUST NOT allow the epoch to exceed 2^48-1"; receivers
  do not enforce it: "receiving implementations MUST NOT enforce this
  rule"). Unprotected records have their own counter, up to `2^48 - 1`
  (§4). Two write epochs are enough only if the handshake layer keeps
  erratum 8047 (below): move to a new epoch only once the KeyUpdate and
  every earlier message are acknowledged (TODO for M8, §3.12).
- **Epoch 1 (0-RTT) is refused** (`Misuse::EarlyDataEpoch`): early data
  is not supported (§2). Every protected epoch therefore comes from the
  one handshake, which is what RFC 8449 §4 asks of the record_size_limit
  ("Records are subject to the limits that were set in the handshake that
  produces the keys"), so our limit applies to every protected epoch.
- **Read epochs: up to three consecutive** (`MAX_READ_EPOCHS`), not two
  as §5.4's table said: the one in use (the newest a record deprotected
  in), the one before it, and the one after it, installed when the peer's
  KeyUpdate arrives and before the peer uses it. RFC 9147 §8: "receivers
  MUST retain the pre-update keying material until receipt and successful
  decryption of a message using the new keys"; §4.2.1 allows keeping old
  keys "for up to the default MSL". The layer has no clock: when a record
  deprotects in a newer epoch, epochs older than the one before it are
  dropped, and the caller ends the grace period of the one before with
  `retire_read`. At most one installed epoch may be unused: read keys
  for another epoch are refused (`Misuse::TooManyEpochs`) while one waits
  (RFC 9147 §8: "implementations MUST NOT send records with the new keys
  or send a new KeyUpdate until the previous KeyUpdate has been
  acknowledged"), and before any record has deprotected only the first
  keys go in. So a server installs the client's epoch-3 keys once the
  client's epoch-2 records are in use (at the client's Finished), not
  when it derives them. The next installable epoch only moves forward, so
  an epoch is never installed twice (read keys can be derived again,
  §3.10), and three consecutive epochs differ in their two epoch bits, so
  the header always names one.
- **Epoch reconstruction** (`reconstruct_epoch`, RFC 9147 §4.2.2), in
  the RFC's order: the epoch in use if its bits match ("If the epoch bits
  match those of the current epoch"), else "the most recent past epoch
  which has matching bits", else the newer (waiting) epoch, which the RFC
  algorithm does not cover because it assumes no newer records arrive.
  With three consecutive epochs at most one matches, so the order only
  matters to other callers; a property test checks it on arbitrary sets. A record four epochs old is taken as a newer epoch with the
  same bits and fails deprotection (counted against that key), which is
  what the two bits allow.
- **Sequence number reconstruction** (`reconstruct_seq(next_expected,
  wire, SeqLen)`, with `SeqLen::Eight` or `SeqLen::Sixteen`): "the full sequence number which is numerically
  closest to one plus the sequence number of the highest successfully
  deprotected record in the current epoch" (§4.2.2), within `0..2^64`;
  on a tie (exactly half the wire range) the larger, as QUIC does (RFC
  9000 Appendix A.3). The reference is the replay window's highest
  accepted number, so only authenticated records move it.
- **The replay window** is a runtime size from 32 (RFC 6347 §4.1.2.6: "A
  minimum window size of 32 MUST be supported") to 1024, 128 by default
  (§5.3), on a fixed 1024-bit ring bitmap, rather than a const generic, so
  that the size is configuration. One window per epoch. DTLS 1.3 checks
  and updates it after deprotection (RFC 9147 §4.5.1: "This check SHOULD
  happen after deprotecting the record"; "The window MUST NOT be updated
  ... until that record has been deprotected successfully"). DTLS 1.2
  checks it first and updates it after (RFC 6347 §4.1.2.6: "This SHOULD
  be the first check"; "The receive window is updated only if the MAC
  verification succeeds"). Unprotected records have no window: they
  cannot be authenticated, and the handshake layer deduplicates them by
  `message_seq`.
- **Unprotected records are marked and can be shut off.**
  `Opened::is_protected()` is false for epoch 0, whose records are not
  authenticated. `refuse_unprotected()` (one way) makes the layer discard
  them (`Discard::Unprotected`) once the handshake no longer needs them.
  RFC 9147 §6.1 lists the "three unencrypted messages in DTLS, namely
  ClientHello, ServerHello, and HelloRetryRequest", and after the
  handshake ACKs are protected (§7: "After the handshake, implementations
  MUST use the highest available sending epoch"). So a DTLS 1.3 server
  calls it when the client's Finished verifies (the client's final flight
  and its retransmissions are in epoch 2; a new ClientHello is a new
  association, §5.11, for the acceptor); a client calls it when its final
  flight is acknowledged, because until then the server may retransmit
  its flight, ServerHello included (§5.8.1). DTLS 1.2 keeps them for the
  period of RFC 6347 §4.2.4 ("for at least twice the default MSL ... MUST
  respond to a retransmit of the peer's last flight"), since the client's
  last flight has ClientKeyExchange and ChangeCipherSpec in epoch 0.
  (M11: the DTLS 1.2 server calls it when its handshake completes
  instead, since it recognises the client's retransmitted flight by its
  protected Finished; §3.12, "As implemented (M11)".)
- **Errors carry a `Disposition`** (`Discard`, `Fatal`, `Refused`) instead
  of the caller knowing which kinds to drop. Every invalid received record
  is `RecordError::Discarded(Discard::...)` (framing, unexpected layout,
  unknown epoch, too short, too long, failed deprotection, replay,
  unprotected after the handshake, per-datagram cap) with no alert. Fatal:
  `MissingContentType` (unexpected_message, RFC 8446 §5.4; the record is
  authentic, so it is the peer's error), `AuthFailureLimit` (no alert; RFC
  9147 §4.5.3 names none), `EpochExhausted`, the peer's
  `InvalidRecordSizeLimit` (illegal_parameter) and
  `Crypto(SequenceReused)` (the layer's own invariant broke). **After a
  fatal error the layer is spent**: every call returns that error (once
  per datagram from `open_next`), except that an alert can still be
  sealed to send the fatal alert (§5.7). `RecordError` carries
  `DecodeErrorKind` and `CryptoError` of the sibling crates; with lockstep
  versions (§8) that coupling costs no extra semver break.
- **No `RecordOverflow` alert.** Every length limit is visible before
  deprotection (the DTLS 1.3 inner plaintext is the ciphertext less the
  16-byte tag), so an over-long record is not known to be the peer's and
  is discarded like any invalid record (RFC 9147 §4.5.2). For the
  record_size_limit RFC 8449 §4 allows it: "a DTLS endpoint that receives
  a record larger than its advertised limit MAY either generate a fatal
  "record_overflow" alert or discard the record".
- **Records with less than 16 bytes of ciphertext** are discarded (RFC
  9147 §4.2.3) but **not counted** against the integrity limit: no
  forgery attempt reached the AEAD. A record whose deprotection fails is
  zeroed in the caller's buffer.
- **The integrity limit** (RFC 9147 §4.5.3: 2^36 failures for AES-GCM and
  ChaCha20-Poly1305, from `AeadLimits`): failures are counted per read
  key. Past the limit, keys older than the epoch in use are dropped and
  the connection goes on ("Once a key update has been initiated, the
  previous keys can be dropped when the limit is reached rather than
  closing the connection"); keys in use or waiting end the connection
  (`AuthFailureLimit`, "SHOULD immediately close the connection"). "Once a
  key update has been initiated" refers to our own update_requested,
  which the record layer cannot see; dropping keys the peer may still use
  (its retransmitted KeyUpdate in the old epoch, if our ACK was lost)
  could stall the connection, so the layer drops only keys the peer has
  already left. `should_request_key_update` advises an update_requested
  KeyUpdate from 2^35 failures (half) on the keys in use or waiting.
- **Work per datagram is capped**: at most 32 records
  (`max_records_per_datagram`) and 4 failed deprotections
  (`max_failures_per_datagram`) per datagram by default; the rest is
  discarded unread (`Discard::DatagramLimit`). Without the cap a 64 KiB
  datagram could hold about 3600 minimal records, each an AEAD attempt.
- **The confidentiality limit** (RFC 8446 §5.5: 2^24.5 records for
  AES-GCM, none below the sequence space for ChaCha20-Poly1305): the count
  is the next sequence number, so numbers skipped with
  `advance_write_seq` count. `needs_key_update` from 2^23 (§5.8), and
  sealing is refused at the limit (`KeyExhausted`); DTLS 1.3 sequence
  numbers stop one short of `2^64 - 1` so no counter wraps, DTLS 1.2 ones
  at `2^48 - 1` (and DTLS 1.2, with no key update, must close). Both
  limits can be lowered in `RecordConfig` (tests use that), never raised.
- **record_size_limit** (RFC 8449 §4): for DTLS 1.3 the limit is the
  DTLSInnerPlaintext ("The value includes the content type and padding
  added in TLS 1.3", up to 2^14 + 1); for DTLS 1.2 the plaintext (up to
  2^14). A peer's value below 64 is `InvalidRecordSizeLimit`
  (illegal_parameter, fatal); our own value below 64 is a configuration
  mistake (`Misuse::RecordSizeLimitTooSmall`, refused); larger values than the protocol's maximum are lowered to it ("an
  endpoint MUST NOT send records larger than the protocol-defined limit").
  Unprotected records are not subject to it. The peer's limit bounds what
  is sealed; ours bounds what is accepted.
- **Opening is one record at a time** (`open_next` with a
  `DatagramCursor`), so that the caller can install keys between two
  records of one datagram (a DTLS 1.2 client's ClientKeyExchange,
  ChangeCipherSpec and encrypted Finished arrive together);
  `open_datagram` iterates for callers that do not need that. The
  plaintext is a range of the caller's datagram (deprotected in place).
- **DTLS 1.2**: the additional data uses the version on the wire (RFC
  6347 §4.1.2.1); the AES-GCM explicit nonce is `epoch ||
  sequence_number` when sealing and whatever the record carries when
  opening (dimpl draws it at random, which RFC 5288 §3 allows).
- **API shapes**: `SealOptions::seq_len` and `reconstruct_seq` take a
  `SeqLen` enum rather than a bool; usage is reported as `WriteUsage` and
  `ReadUsage` (no zeroed fields); `WriteKeys::epoch()` and
  `ReadKeys::epoch()` are read-only accessors in dtls13-keys.
- **RFC 9147 errata** (checked 2026-12-09 against
  https://www.rfc-editor.org/errata/rfc9147, ID by ID): 8100 (verified,
  editorial, §4.1: "ack(26)") changes nothing here. Reported, not
  verified: 8141 (§4, Nick Harper, 2024-10-15: the AEAD uses the 64-bit
  sequence number, not the 128-bit record number), which is what this
  crate does; 8050 (§8: let receivers enforce an epoch limit of
  2^16 - 1), not adopted, since the published text forbids receivers to
  enforce the sender's limit; 8047 (§8: send with new keys only once the
  KeyUpdate and all preceding messages are acknowledged) is the handshake
  layer's (M8), and `MAX_WRITE_EPOCHS` relies on it; 8048 (§5.2,
  message_seq must not wrap) is the handshake layer's; 8051 (§6.1,
  "initial handshake" wording), 8066 (§5, legacy_session_id), 8067
  (§5.3), 8107 and 8108 (§7, §7.2, ACKs) do not concern the record
  layer. RFC 9853 updates RFC 9147 for connection IDs only.

### 3.8 `dtls13-fragment`

**Responsibility.** Turn handshake messages into fragments that fit the path
MTU, reassemble incoming fragments (in any order, with duplicates and
overlaps), keep the current outgoing flight for retransmission, run the
retransmission timer, and track which records to acknowledge (1.3) or which
flight to resend (1.2).

**Pure or stateful.** Stateful, but with no keys: it works on plaintext
handshake bytes. `Fragmenter` is pure.

**Implements.** RFC 9147 §5.2 (message_seq rules), §5.5 (fragmentation and
reassembly; "DTLS implementations MUST be able to handle overlapping fragment
ranges"; retransmitted bytes must not change), §5.7 (flights), §5.8.1 (the
state machine: PREPARING, SENDING, WAITING, FINISHED), §5.8.2 (timer: 1 s
initial, doubling, at least 60 s cap; 1.5 x RTT when measured), §5.8.3 (at most
10 records per transmission), §7 (ACKs: which records to ACK, empty ACK, when
to send), §7.2 (receiving ACKs: drop acknowledged fragments from the flight).
RFC 6347 §4.2.3 (fragmentation), §4.2.4 and §4.2.4.1 (timeout and
retransmission for 1.2, whole-flight resend).

**API sketch.**

```rust
pub struct Reassembler { /* next expected message_seq, partial messages, byte accounting */ }
impl Reassembler {
    pub fn new(limits: ReassemblyLimits) -> Self;
    /// Feed one fragment. Fragments for already-delivered messages are reported
    /// as `Push::Old` (the peer retransmitted: we may need to resend our flight).
    pub fn push(&mut self, frag: &HandshakeFragment<'_>) -> Result<Push, FragmentError>;
    /// The next complete message, in message_seq order.
    pub fn pop(&mut self) -> Option<HandshakeMessage>;
    pub fn buffered_bytes(&self) -> usize;
}
pub struct ReassemblyLimits {
    pub max_message_len: usize,     // per message, by type (ClientHello, Certificate, ...)
    pub max_buffered_bytes: usize,  // all partial messages together
    pub max_messages_ahead: u16,    // how far past next_seq we buffer
}
pub struct Fragmenter;
impl Fragmenter {
    pub fn fragments<'m>(msg: &'m HandshakeMessage, message_seq: u16, max_fragment: usize) -> impl Iterator<Item = FragmentRef<'m>>;
}
pub struct Flight { /* messages with epoch, acked byte ranges per message (1.3) */ }
impl Flight {
    pub fn push(&mut self, epoch: u64, msg: Arc<[u8]>); // shared buffers, e.g. one Certificate message for all sessions
    pub fn on_ack(&mut self, acked: &[RecordNumber]);
    pub fn next_records(&mut self, budget: &mut SendBudget) -> Option<OutgoingFragment<'_>>;
    pub fn is_fully_acked(&self) -> bool;
}
pub struct RetransmitTimer { /* initial, max, current, deadline, retransmissions */ }
impl RetransmitTimer {
    pub fn arm(&mut self, now: Instant);
    pub fn deadline(&self) -> Option<Instant>;
    pub fn on_timeout(&mut self, now: Instant) -> TimerAction; // Retransmit or GiveUp
    pub fn on_rtt_sample(&mut self, rtt: Duration);
}
pub struct AckTracker { /* received record numbers to acknowledge, bounded */ }
```

**Error model.** `FragmentError`: `MessageTooLarge { msg_type, len }`,
`BufferLimit`, `InconsistentLength` (fragments of one message disagree on
`length` or type; maps to illegal_parameter), `ConflictingBytes` (an overlap
changes bytes already received; maps to illegal_parameter, RFC 9147 §5.5),
`TooFarAhead`.

**As implemented (M6).** Differences from the sketch above, and why. The
rules were checked against the RFC texts (RFC 9147 §4.2.1, §5.2, §5.5,
§5.7, §5.8, §7; RFC 6347 §4.2.3, §4.2.4; fetched 2026-12-09) and RFC
9147's errata.

- **Errors carry a `Disposition`** (`Drop`, `Fatal`, `Refused`), as in
  the record layer (§3.7). `Fatal`, with an alert: `MessageTooLarge`
  (illegal_parameter, as OpenSSL does for an excessive message size),
  `InconsistentLength`, `InconsistentType` (split out of
  `InconsistentLength`), `ConflictingBytes`, `AckEpochTooHigh` (all
  illegal_parameter) and `FragmentOutOfRange` (decode_error; the codec
  never decodes such a fragment, so only a hand-built one gets here).
  `Drop`, no alert, and the record must not be acknowledged (RFC 9147 §7,
  "MUST NOT acknowledge records containing handshake messages or
  fragments which have not been processed or buffered"): `BufferLimit`,
  `TooFragmented` and `TooFarAhead`. RFC 9147 §5.2 lets a receiver discard
  a future message ("SHOULD queue the message but MAY discard it"), so a
  full buffer is not the peer's fault; the peer sends the fragment again,
  and the handshake deadline (§5.5) ends a handshake that never fits.
  `Refused`: `SequenceExhausted`, `FlightFull`, `BufferTooSmall`,
  `InvalidConfig`. Every error leaves the state as it was (checked by the
  fuzz target): a fragment replaces or evicts messages only once every
  check passed.
- **`Reassembler::push(frag, Protection)` knows whether the record was
  authenticated** (added after the review of the M6 pull request).
  `Protection::Unprotected` is for records anyone on the path can forge:
  DTLS 1.3 epoch 0 (ClientHello, ServerHello, HelloRetryRequest) and every
  DTLS 1.2 handshake record before Finished. An epoch-blind reassembler let
  a forged first fragment fix a message's type and length, so that the
  genuine message then ended the connection with a fatal
  InconsistentLength; and a forged fragment counted as the start of the
  peer's next flight, which stops our retransmissions (implicit ACK) and
  hangs the handshake. The rules now:
  - an unprotected fragment never causes a fatal error: where a protected
    one would (length or type mismatch, changed bytes, too large, past the
    end), it is dropped as `UnprotectedRejected` (RFC 6347 §4.1.2.7 and
    RFC 9147 §4.5.2 discard bad records silently);
  - a message's bytes come all from protected or all from unprotected
    records (retransmissions use the original epoch, RFC 9147 §4.2.1); an
    unprotected fragment for a message with protected bytes is dropped,
    and a protected fragment replaces a message whose bytes are all
    unprotected;
  - when unprotected fragments disagree with each other, either may be the
    forgery: the newer one replaces the message (last writer wins), so a
    genuine copy always displaces an earlier forgery and a message sent in
    one fragment completes as soon as one genuine copy arrives (an earlier
    version discarded both, which let a forgery sent before every copy
    block the message for good);
  - to find room, a protected message evicts any unprotected messages and
    an unprotected message evicts unprotected messages farther ahead than
    itself, the farthest first (all or nothing), so forged messages far
    ahead cannot hold the ahead budget against genuine closer ones;
  - `has_started` counts protected messages only;
  - `refuse_unprotected` (one way) refuses unprotected fragments from the
    point where every message the peer may still send is protected, and
    discards unprotected messages already buffered, so that a forged
    unprotected message that completes first is never delivered in place
    of the genuine protected one.

  Residual risk, while a flight is unprotected (DTLS 1.2 up to
  ChangeCipherSpec; the DTLS 1.3 ServerHello and HelloRetryRequest): an
  attacker who slips a conflicting forgery between two genuine fragments
  of a multi-fragment message, every time, keeps it from completing until
  the handshake deadline; forged messages held at sequence numbers closer
  to the next one keep the ahead budget from later genuine messages until
  the genuine copies of those closer messages replace them; a forged
  message that completes before the genuine one, or a forged fragment of
  the right type and length that fills the missing range of a genuine
  partial message with garbage, is delivered (the handshake then fails on
  it, as with any unauthenticated DTLS 1.2 message). None of these ends
  the connection by itself or costs more than the limits.
- **`Reassembler::push` returns `Push`**: `Old { message_seq }` (below
  `next_receive_seq`, discarded, §5.2 "MUST be discarded") or
  `Buffered { new_bytes, complete, out_of_order }`. `out_of_order` is the
  ACK trigger of §7.1 ("not the next expected message or ... not the
  next piece of the current message"). Whether an `Old` fragment means
  that the peer retransmitted a flight we answered (§5.8.1 case 3) or is
  part of the flight still being received (and its record may be
  acknowledged) depends on where the peer's flight started, which the
  handshake layer knows. `Reassembler::starting_at` starts at another
  `message_seq` (a connection created from ClientHello 1 after a
  stateless HelloRetryRequest).
- (M11) **`next_ready_protection`** says whether the message `pop` would
  return came in protected records, without taking it: the DTLS 1.2
  server takes the unprotected messages of its peer's flight one by one
  and leaves a protected Finished that arrived before the
  ChangeCipherSpec in place (§3.12, "As implemented (M11)").
- (M11) **`FlightConfig::partial_fragment_ends_record`**, on in
  `FlightConfig::dtls12` only: a fragment that is not a whole message is
  the last one in its record (whole messages still share records). RFC
  6347 §4.2.3 allows any packing, but webrtc-rs `dtls` 0.17's
  `FragmentBuffer::push` slices each fragment of a record by the
  handshake header's *message* length instead of its fragment_length, so
  a partial fragment swallows the rest of the record and a fragmented
  flight 4 never completes (found by the M11 interop tests, §9.5). The
  cost is one 13-byte record header per message that is split. DTLS 1.3
  flights are packed as before (webrtc-rs has no DTLS 1.3, and the
  recorded DTLS 1.3 vectors stay byte for byte).
- **`pop` returns a `Message`** (`msg_type`, `message_seq`, owned
  `body`) rather than the codec's `HandshakeMessage`, which is the decoded
  body. `Message::tls_header` (DTLS 1.3 transcript, §5.2) and
  `Message::dtls12_header` (DTLS 1.2 transcript as if unfragmented, RFC
  6347 §4.2.6) give the bytes the transcript needs before the body.
- **`ReassemblyLimits`** has per-type message limits (defaults from §5.4
  and Q2: ClientHello 8 KiB, Certificate 16 KiB, others 1 KiB; and 4 KiB
  for ServerHello, EncryptedExtensions, CertificateRequest and
  NewSessionTicket, which a client receives and which pass 1 KiB with a
  hybrid share or certificate_authorities), 24 KiB buffered in all, and a
  new bound, `max_ahead_bytes` (8 KiB), on messages past the next one.
  `validate` requires `largest message limit + max_ahead_bytes <=
  max_buffered_bytes`, so the next expected message always fits whatever
  is buffered ahead of it: without the reserve, unprotected epoch-0
  fragments claiming long future messages could fill the buffer and stall
  the handshake, and evicting buffered fragments instead could drop bytes
  already acknowledged, which the peer would never resend (§7.2).
- **`max_messages_ahead` is 8**, not 4 as §5.4 first said: a DTLS 1.3
  server flight has up to six messages (ServerHello to Finished), and with
  4 a client that receives the Finished first would drop it.
- **Memory is accounted by the claimed `length`**: a message's buffer is
  allocated whole when its first fragment is accepted, after the limits
  are checked, so the cost is bounded by the limits and the copy is
  linear. Received ranges are a sorted list of at most 32 disjoint ranges
  per message (`MAX_RANGES_PER_MESSAGE`); a fragment that would make a
  33rd is dropped (`TooFragmented`): honest senders send contiguous
  ranges, so holes come only from lost fragments.
- **`Fragmenter` is a value** (`Fragmenter::new(max_len)`, where
  `max_len` counts the 12-byte header) with `fragments` and
  `fragments_in(range)`, yielding the codec's `HandshakeFragment`. An
  empty message is one empty fragment.
- **`Flight`** takes messages as `push(epoch, msg_type, message_seq,
  Arc<[u8]>)` and, for DTLS 1.2, `push_change_cipher_spec(epoch)`
  (flights 5 and 6 of RFC 6347 §4.2.4 contain it, and it must be resent
  in its place). Instead of `next_records(&mut SendBudget)`, a
  transmission is `begin_transmission(now)` followed by
  `next_record(out) -> Option<RecordPayload { epoch, content_type, len
  }>`: the flight writes one record's payload, packing fragments of
  consecutive messages of one epoch (§5.5: several messages may share a
  record), and the caller seals it and reports its record number with
  `record_sent` (DTLS 1.3, §7.2: "track which messages appear in which
  records"). The anti-amplification budget (§5.2) stays with the
  handshake layer, which simply stops calling `next_record`. The record
  size is the caller's per call, so a retransmission after a PMTU change
  uses smaller, overlapping fragments (RFC 9147 §5.5).
- **At most 10 records per transmission for DTLS 1.3**
  (`FlightConfig::dtls13`, the default; §5.8.3), **no cap for DTLS 1.2**
  (`FlightConfig::dtls12`): DTLS 1.2 has no ACKs, so a capped flight
  would wait a full timeout for its rest and the retransmission limit
  would cover only half as many full resends (review of the M6 pull
  request). A transmission sends what is neither acknowledged nor sent
  yet in the current round; a round ends when every unacknowledged byte
  was sent once. `round_pending` says that the cap cut a round short, so
  the caller may begin the next transmission early.
- **`on_ack(now, ack_epoch, records)`** returns `AckOutcome { newly_acked,
  complete, rtt_sample }`. An ACK naming a record of a higher epoch than
  its own is refused (`AckEpochTooHigh`): RFC 9147 §7 requires ACK records
  in an epoch "equal to or higher than the record which is being
  acknowledged", and erratum 8108 (reported) asks the receiver to
  terminate with illegal_parameter. The RTT sample is the time since the
  transmission that carried the newly acknowledged records (the shortest),
  given only while no byte was sent twice (§5.8.2), so a flight over the
  cap still gives one. `acknowledge_all` is the implicit acknowledgement
  by the peer's next flight (§7.2). Sent fragments are indexed by record
  number (an ACK costs O(n log m)); past `max_tracked_fragments` (256)
  the oldest records are forgotten whole, an ACK for them has no effect,
  and their bytes are sent again. ACKs in epoch 0 are not authenticated; the
  handshake layer decides whether to apply them.
- **`RetransmitTimer`**: `arm` (a new flight; idle reset after 10 times
  the value, §5.8.2 MAY), `on_timeout -> TimerAction::{Wait, Retransmit,
  GiveUp}` (doubles up to the cap and re-arms itself; gives up after
  `max_retransmissions`, 7), `disarm`, `on_rtt_sample` (1.5 x RTT),
  `reset` (DTLS 1.2: "the value may be reset to the initial value" after a
  flight without loss), `ack_delay` (a quarter of the value, §7.1). New: a
  floor of 100 ms under RTT-based values (RFC 9147 has none; a tiny or
  forged sample must not make the timer spin) and a cap of 1 hour on any
  configured value, so `now + value` never overflows. The cap may be set
  below 60 s (Q2 keeps 60 s by default; RFC 9147 §5.8.2 allows profiles).
- **`on_peer_retransmit(now) -> bool`** rate-limits resends caused by the
  peer's retransmissions to one per timer value (§5.5 of this document),
  counted per flight (`arm` starts the count again).
  Unlike RFC 9147 §5.8.1 case 3 ("adjusts and re-arms the retransmit
  timer") it neither doubles the value, nor counts towards the limit, nor
  moves the deadline: those retransmissions may be replays of unprotected
  epoch-0 messages by anyone, which must neither end nor delay the
  handshake.
- **`AckTracker`** keeps up to 64 record numbers, sorted, and evicts one
  already carried by an ACK first; `record` returns whether the new
  record is kept. `write_ack(ack_epoch, out)` names only
  records of epoch `ack_epoch` or lower (§7) and, when `out` is short,
  records not yet acknowledged first (§7.1); an empty ACK is possible.
  `schedule`, `deadline`, `is_due`, `cancel` and `clear` (the peer's next
  flight started) handle when.
- **`SendSequence`** (new) hands out `message_seq` from 0 (or from where a
  stateless HelloRetryRequest left it) and refuses to wrap (erratum 8048,
  reported: "Implementations MUST NOT allow message_seq to wrap"). The
  reassembler likewise treats everything as old once message 65535 was
  delivered.
- **The state machine of §5.8.1** (PREPARING, SENDING, WAITING, FINISHED)
  is not a type here: the handshake layer composes it from `Flight`,
  `RetransmitTimer`, `Reassembler` and `AckTracker`, as the crate's
  simulation test does (§9.1).
- **RFC 9147 errata** (checked 2026-12-09, as in §3.7): 8048 (§5.2,
  message_seq must not wrap) is followed; 8108 (§7.2, an ACK naming a
  higher epoch) is followed; 8107 (§7, no ACKs in epoch 1) concerns the
  epoch the handshake layer seals an ACK in; it does not arise without
  early data.

### 3.9 `dtls13-cookie`

**Responsibility.** Create and check stateless cookies bound to the client
address, with rotating secrets, so the server can validate the client's address
before allocating anything per client.

**Pure or stateful.** Nearly pure: a `CookieKeys` value derives per-period keys
from a master secret and caches the current and previous one. It can be shared
read-only between threads; there is no shared mutable state to coordinate.

**Implements.** RFC 9147 §5.1 (the cookie must be verifiable without per-client
state; the hash of ClientHello1 must be recoverable; secret rotation with an
overlap window; an invalid cookie aborts with illegal_parameter in 1.3), RFC
8446 §4.2.2 (cookie extension, up to 2^16-1 bytes), RFC 6347 §4.2.1 (HVR cookie
up to 255 bytes; bind version, random, session_id, cipher_suites and
compression_methods; an invalid cookie SHOULD be treated like no cookie in
1.2).

**Design.**

- Master secret: 32 random bytes from the provider at start, or supplied by the
  user so that several server instances behind one address accept each other's
  cookies.
- Per-period key: `K_i = HKDF-Expand(master, "dtls13 cookie" || i, 32)` with
  `i = unix_seconds / period`. Every thread and every instance derives the same
  key with no coordination. Cookies from period `i` and `i - 1` are accepted.
- Layout: `key_period_low (1) || issued_at (4, unix seconds) || payload ||
  tag (16)`, with `tag = HMAC-SHA256(K_i, version || client address ||
  key_period_low || issued_at || payload)[..16]`. A 128-bit tag is ample for an
  online forgery attempt that must also arrive within the lifetime.
- Lifetime: default 30 s, checked against `issued_at`; future timestamps beyond
  a small skew are rejected.
- Address binding: IP and port by default (rproxy keys sessions by both);
  IP only as an option.
- The 1.3 payload carries what the server needs to continue statelessly
  (§5.1): the chosen cipher suite, the group requested in the HRR (or none),
  and `Hash(ClientHello1)` (32 or 48 bytes). Total under 100 bytes.
- The 1.2 payload is empty; instead the tagged data includes a hash of the
  ClientHello fields RFC 6347 §4.2.1 lists. Total 21 bytes (1 + 4 + 16), well
  under the 255-byte limit.

**Cookie binding for DTLS 1.3** (MUST; written in M4, where
`dtls13-keys` exposes `ClientHello1Hash` for the cookie). A stateless
server continues from the cookie alone, so the cookie MUST:

- be authenticated with a keyed MAC under a server secret (the tag above),
  so that a client cannot choose any value below;
- carry `Hash(ClientHello1)` (`ClientHello1Hash::as_bytes`);
- carry the cipher suite chosen for the HelloRetryRequest
  (`ClientHello1Hash::suite`): the hash means something only for that
  suite's hash function, and the server continues with that suite
  (`Transcript::after_hello_retry` refuses another);
- carry everything needed to rebuild the HelloRetryRequest byte for byte
  (RFC 9147 §5.1: "the complete HelloRetryRequest contents are needed"):
  the `selected_group` of its `key_share`, if any, and every other field
  the server put in it; the HelloRetryRequest is a deterministic function
  of the cookie content;
- be bound to the client's IP address and port (Q10);
- expire (`issued_at` and the lifetime above).

**API sketch.**

```rust
pub struct CookieKeys { /* master, period, lifetime, cached (i, K_i) pairs */ }
impl CookieKeys {
    pub fn new(provider: &dyn CryptoProvider, config: CookieConfig) -> Result<Self, CookieError>;
    pub fn with_master_secret(provider: &dyn CryptoProvider, master: [u8; 32], config: CookieConfig) -> Result<Self, CookieError>;
    pub fn mint(&self, now: UnixTime, ctx: &CookieContext<'_>, payload: &[u8], out: &mut [u8]) -> Result<usize, CookieError>;
    /// Returns the payload if the cookie is genuine, fresh and bound to this context.
    pub fn verify<'c>(&self, now: UnixTime, ctx: &CookieContext<'_>, cookie: &'c [u8]) -> Result<&'c [u8], CookieError>;
}
pub struct CookieContext<'a> { pub version: ProtocolVersion, pub peer: &'a [u8] /* encoded address */, pub bound: &'a [u8] /* e.g. 1.2 hello fields hash */ }
pub struct CookieConfig { pub period: Duration, pub lifetime: Duration, pub max_skew: Duration }
```

**Error model.** `CookieError`: `Malformed`, `BadTag`, `Expired`, `FromFuture`,
`UnknownPeriod`, `BufferTooSmall`. Callers must not tell the peer which one
happened.

**As implemented (M7).** Differences from the sketch above, and why. The
rules were checked against the RFC texts (RFC 9147 §5, §5.1; RFC 6347
§4.2.1; RFC 8446 §4.2.2, §4.4.1; RFC 9846 §4.1, §4.3.2; fetched
2026-12-09).

- **One typed call per version** instead of `mint(payload)` with a
  `CookieContext { version, peer, bound }`: `mint_dtls13` /
  `verify_dtls13` take and return an `HrrState` (cipher suite,
  `selected_group`, `Hash(ClientHello1)`, and up to 64 bytes of `extra`
  for anything else the server puts in its HelloRetryRequest), and
  `mint_dtls12` / `verify_dtls12` take the `ClientHelloParams` RFC 6347
  §4.2.1 lists. So a cookie cannot be made without what "Cookie binding
  for DTLS 1.3" requires. The two versions differ in the domain label
  that starts the tag input (`"dtls13 cookie hrr v1"`, `"dtls13 cookie
  hvr v1"`) and in their layouts, so neither verifies as the other.
- **No dependency on dtls13-keys** (both are level 2): `HrrState` holds
  the suite's code point and the hash bytes, which the handshake gets
  from `ClientHello1Hash::suite` / `as_bytes` and gives back to
  `ClientHello1Hash::new`. The crate depends on dtls13-codec directly
  (code points, `Reader` / `Writer`; §3.3 updated). A test-only
  dev-dependency on dtls13-keys checks, on RFC 8448 §5 and the dimpl
  DTLS 1.3 capture, that the transcript rebuilt from a cookie equals the
  stateful one. Minting checks the hash length against the provider's
  suite.
- **Layout.** DTLS 1.3: `key_id (1) || issued_at (4) || cipher_suite (2)
  || flags (1) || [selected_group (2)] || hash_len (1) || hash ||
  extra_len (1) || extra || tag (16)`, 58 to 140 bytes (with `extra`
  empty at most 76, "under 100" as planned). DTLS 1.2: `key_id (1) ||
  issued_at (4) || tag (16)`, 21 bytes as planned, but the ClientHello
  fields enter the tag directly, each with its length prefix, rather
  than through a hash first (same binding, no hash context to allocate).
  The tag is the first 16 bytes of HMAC-SHA256 over `label || client
  address || everything before the tag` (DTLS 1.2: `label || address ||
  key_id || issued_at || the fields`). Nothing in a cookie is secret
  (the client knows ClientHello1), so it is authenticated, not encrypted
  (RFC 8446 §4.2.2: "protected with some suitable integrity protection
  algorithm").
- **Keys and rotation.** A cookie starts with the id of its key (RFC
  9147 §5.1: "[RFC7296] suggests adding a key identifier to cookies"),
  so verifying costs one HMAC whatever the number of keys held. Two
  modes: **by hand** (`with_secret`, `new` with a random secret;
  `rotate` / `rotate_to` keep the old key as the previous one, a second
  rotation or `retire_previous` drops it), and **on a schedule** as
  sketched (`with_schedule`): key `g = unix_seconds / rotation_period`
  is `HKDF-Expand(HKDF-Extract(seed), "dtls13 cookie" || g (8 bytes),
  32)`, its id the low byte of `g`. The extract step makes any 32-byte
  seed a proper PRK (RFC 5869 §2.3). **Acceptance does not depend on a
  cache** (review of the M7 pull request): a cookie is minted with the
  key of the generation of `now`, and checked with the key of the
  generation of its issue time, which its age gives exactly (`issued =
  now - age`, after the age check); its key id must be that
  generation's. The set caches `g - 1`, `g` and `g + 1` around the time
  of its last `refresh(&mut self, now)`; a generation it does not cache
  is derived for the call (one HKDF-Expand and one HMAC key, a heap
  allocation). So a minter or verifier that was not refreshed, or whose
  clock differs from the other's within `max_skew`, still agrees, and
  `refresh` (cheap within a period) is only an optimisation.
  `rotation_period` must be at least `lifetime + max_skew` (1 hour by
  default), so a fresh cookie is within one generation of `now`, which a
  refreshed set caches. Minting and verifying stay `&self` and lock-free
  (no interior mutability), so one `Arc<CookieKeys>` serves every
  receive loop. With timestamps in every
  cookie, rotation is defence in depth (RFC 9147 §5.1 offers the two as
  alternatives); it bounds how long one key is in use.
- **Address binding: IP and port only** (Q10); the "IP only" option of
  the sketch is not a mode. `ClientAddress` encodes IPv4 + port, IPv6 +
  port + scope id (the flow label is left out), and an IPv4-mapped IPv6
  address as its IPv4 address (a dual-stack socket sees the same
  client). `ClientAddress::opaque` (up to 64 bytes) covers other
  transports and other choices, such as the IP alone, without a flag
  that could be set by mistake.
- **Time.** `UnixTime` (wall-clock seconds, passed in): several
  instances must agree on a cookie's age, which `Instant` cannot do.
  `issued_at` is 32 bits and ages are computed modulo 2^32, so the wrap
  in 2106 does not matter. A cookie is accepted from `issued_at -
  max_skew` to `issued_at + lifetime` inclusive; `lifetime` 30 s by
  default (1 s to 1 h), `max_skew` 5 s (up to 60 s). The default
  lifetime is shorter than the longest retransmission timeout (60 s, RFC
  9147 §5.8.2): a DTLS 1.3 ClientHello2 retransmitted more than 30 s
  after its cookie was issued gets illegal_parameter (§5.1, MUST) and the
  client starts again. `CookieConfig` is `#[non_exhaustive]`: start from
  `default()` and assign fields.
- **Order of checks**: length and layout, key id, age (scheduled keys:
  age, then key id), then the tag with
  the provider's `ct_eq`. No HMAC is computed for a malformed, unknown-key
  or stale cookie. None of these is a secret (the client sees the
  cookie), and the error goes to the caller only.
- **Errors**: `Malformed`, `UnknownKey` (the sketch's `UnknownPeriod`),
  `Expired`, `FromFuture`, `BadTag`, all `Disposition::Invalid`, whose
  `alert()` is illegal_parameter (RFC 9147 §5.1, MUST for DTLS 1.3); a
  DTLS 1.2 server sends a new HelloVerifyRequest instead (RFC 6347
  §4.2.1, SHOULD). `BufferTooSmall`, `InvalidInput`, `InvalidConfig`,
  `Misuse` and `Crypto` are `Disposition::Refused`.
- **No allocation**: the tag input is joined in a 512-byte stack buffer
  and passed to the provider as one slice (the aws-lc-rs provider joins
  multi-part HMAC input in a heap buffer), so minting and verifying
  allocate nothing on the Rust heap (a test with a counting allocator);
  only a DTLS 1.2 ClientHello with more than about 190 cipher suites falls
  back to the multi-part call. Keys are built (and boxed) only at
  construction and rotation (and, for scheduled keys, for a generation
  the cache does not hold).
- **Replay** (documented in the crate): a cookie verifies only from its
  address and port and within its lifetime, so replaying it gains
  nothing over asking for a fresh one from that address; the DTLS 1.2
  cookie is bound to the ClientHello random, the DTLS 1.3 cookie to
  `Hash(ClientHello1)`. A stateless server cannot see a second use;
  what a verified cookie allows is the caller's admission policy (§4.1).
- The fuzz target `cookie_verify` (§9.3) checks both versions: arbitrary
  bytes never verify, and a genuine cookie with an arbitrary mask, from
  an arbitrary address, at an arbitrary age, after 0 to 3 rotations,
  verifies exactly when nothing changed, the address is the same, the
  age is in range and the key is held.

### 3.10 `dtls13-keys`

**Responsibility.** Key derivation. The TLS 1.3 key schedule parameterized by
the label prefix (so the same code is tested with RFC 8448's `"tls13 "` and
used with DTLS's `"dtls13"`), traffic keys including `sn_key`, Finished,
KeyUpdate secrets, exporters; the TLS 1.2 PRF, extended master secret and key
block; the transcript hash, including the HelloRetryRequest `message_hash`
replacement.

**Pure or stateful.** Mostly pure functions; `Transcript` and `KeySchedule` are
small state holders. All secrets zeroize on drop.

**Implements.** RFC 9147 §5.9 (label prefix "dtls13", no trailing space), §4.2.3
(`sn_key = HKDF-Expand-Label(Secret, "sn", "", key_length)`), §5.2 (1.3
transcript excludes message_seq, fragment_offset and fragment_length), §5.1
(ClientHello1 enters the transcript as `message_hash`); RFC 8446 §4.4.1, §4.4.4,
§7.1, §7.2, §7.3, §7.5. RFC 5246 §5 (PRF), §6.3 (key block), §8.1; RFC 7627 §3
and §4 (session hash, extended master secret); RFC 6347 §4.2.6 (1.2 transcript
includes the DTLS header fields as if unfragmented, and excludes ClientHello1
and HelloVerifyRequest).

**API sketch.**

```rust
pub const DTLS13_PREFIX: &[u8] = b"dtls13";
pub const TLS13_PREFIX: &[u8] = b"tls13 "; // tests only (RFC 8448)

pub fn hkdf_expand_label(hkdf: &dyn Hkdf, prefix: &[u8], secret: &Secret, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), KeyError>;

pub struct KeySchedule { /* suite, prefix, current secret, stage */ }
impl KeySchedule {
    pub fn new(suite: &'static dyn Tls13Suite, prefix: &'static [u8]) -> Self;     // early secret, no PSK
    pub fn into_handshake(self, shared: &SharedSecret, hello_hash: &[u8]) -> Result<HandshakeSecrets, KeyError>;
    pub fn into_application(self, handshake_hash: &[u8]) -> Result<ApplicationSecrets, KeyError>;
}
pub struct TrafficKeys { pub key: Zeroizing<Vec<u8>>, pub iv: [u8; 12], pub sn_key: Zeroizing<Vec<u8>> }
pub fn traffic_keys(suite: &dyn Tls13Suite, prefix: &[u8], secret: &Secret) -> Result<TrafficKeys, KeyError>;
pub fn next_traffic_secret(suite: &dyn Tls13Suite, prefix: &[u8], secret: &Secret) -> Result<Secret, KeyError>; // "traffic upd"
pub fn finished_verify_data(suite: &dyn Tls13Suite, prefix: &[u8], base: &Secret, transcript_hash: &[u8]) -> Result<Output, KeyError>;

pub struct Transcript { /* running hash; buffers ClientHello1 until the suite is known */ }
impl Transcript {
    pub fn add(&mut self, msg_type: HandshakeType, body: &[u8]);
    pub fn replace_with_message_hash(&mut self);       // RFC 8446 §4.4.1
    pub fn from_message_hash(hash: &[u8], alg: HashAlgorithm) -> Self; // stateless HRR resume
    pub fn current(&self) -> Output;
}

pub fn prf_tls12(hmac: &dyn Hmac, secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) -> Result<(), KeyError>;
pub fn extended_master_secret(hmac: &dyn Hmac, pre_master: &[u8], session_hash: &[u8]) -> Result<Zeroizing<[u8; 48]>, KeyError>;
pub fn key_block_tls12(/* ... */) -> Result<Tls12Keys, KeyError>;
```

**Error model.** `KeyError`: `OutputTooLong`, `UnsupportedHash`, `Crypto`.
These are internal_error if they ever happen; none depends on peer input.

**As implemented (M4).** Differences from the sketch above, and why:

- **The prefix is a type, `LabelPrefix`**, with no public constructor,
  instead of `&[u8]` constants: any other prefix would break key
  separation. Verified in RFC 9147 §5.9: "For DTLS 1.3, that label SHALL
  be "dtls13". ... Note that there is no trailing space": six bytes, the
  same length as `"tls13 "`. `LabelPrefix::DTLS13` is the only prefix in
  the default API. `LabelPrefix::TLS13` exists only with the test feature
  `tls13-prefix`, for the RFC 8448 vectors, so that a DTLS connection
  cannot be built with the TLS prefix by mistake (decided after the M4
  review; the sketch's "tests only").
- **The schedule is three stages that consume each other**: `KeySchedule`
  (early secret, no PSK) `.into_handshake(shared, hello_hash)` gives a
  `HandshakeSchedule` and the handshake `TrafficSecrets`;
  `.into_application(handshake_hash)` gives the application
  `TrafficSecrets` and the `Exporter`. Each secret is wiped when its stage
  is consumed. The resumption master secret and the early traffic and
  exporter secrets are not derived (no PSK, no resumption, no 0-RTT, §2).
- **`TrafficSecret` is one direction and one epoch** (2 for the handshake,
  3 and up for application data, RFC 9147 §6.1) and does the per-secret
  work: `write_keys()`, `read_keys()`, `into_next()` (KeyUpdate, consuming the old secret as RFC
  8446 §7.2 asks; refused for a handshake secret and past epoch
  `2^64 - 1`), `finished_verify_data()` and `verify_finished()` (handshake
  secrets only; post-handshake authentication is not supported). The free
  functions `traffic_keys`, `next_traffic_secret` and
  `finished_verify_data` of the sketch became these methods.
- **Keys are the provider's objects, not raw bytes**: an `AeadKey` with
  `NonceMode::xor(iv)` and an `SnMaskKey` from `sn_key`. The key, IV and
  `sn_key` are derived into wiped buffers and handed to the provider, so
  they never leave the crate. The record layer needs exactly these objects
  (§3.7, `EpochKeys`).
- **Sealing keys come out once per secret** (decided after the M4 review).
  The AEAD key's `SealCounter` (§3.6) refuses a repeated sequence number,
  but only within one key object: a second key built from the same secret
  would check afresh and could reuse a nonce. So
  `TrafficSecret::write_keys(&mut self)` gives the `WriteKeys` once
  (`Misuse::WriteKeysTaken` afterwards), and `read_keys(&self)` gives
  `ReadKeys` as often as needed, whose AEAD key is an `OpenKey` that
  cannot seal (the record layer keeps old read keys after a KeyUpdate, RFC
  9147 §8). Retransmissions (RFC 9147 §4.2.1: new records, new sequence
  numbers, same epoch) use the one `WriteKeys` the record layer keeps for
  the epoch. DTLS 1.2 does the same: `MasterSecret12::key_block(&mut self,
  local, ...)` gives `Tls12Keys { write, read: OpenKey }` once.
  `TrafficSecret`, `Exporter` and `MasterSecret12` are not `Clone`.
- **Secret bytes in and out only with the feature `dangerous-keylog`**
  (decided after the M4 review): `dangerous_secret()` (for NSS key logs)
  and `dangerous_from_secret()` on `TrafficSecret`, `Exporter` and
  `MasterSecret12`. Without it a secret can neither be copied out nor
  rebuilt, so the one-sealing-key rule holds; with it, a rebuilt secret
  can give sealing keys again and take any epoch. Off by default; the
  tests that need it require it.
- **`verify_finished` takes the provider** for its `ct_eq`, so a Finished
  value cannot be compared with `==` by accident. `KeyError::BadFinished`
  (decrypt_error) is the one error that depends on peer input.
- **`Transcript` does not buffer ClientHello1.** The server knows the suite
  when it hashes ClientHello1; the client, which does not (it offers
  several suites), comes in M13 and will add buffering then. The transcript
  must start with a ClientHello, and each HelloRetryRequest path is one
  call that does the `message_hash` replacement and adds the
  HelloRetryRequest: `add_hello_retry_request(body)` (stateful) and
  `after_hello_retry(suite, &ClientHello1Hash, hrr_body)` (stateless, the
  sketch's `from_message_hash`). Plain `add` refuses `message_hash` and a
  ServerHello carrying the HelloRetryRequest random (RFC 8446 §4.1.3).
  `client_hello1_hash()` returns a `ClientHello1Hash`, which carries the
  suite it was made for; the stateless restart refuses it for another
  suite (`Misuse::SuiteMismatch`), even one with the same hash function.
  `Transcript::new` takes the suite, not the hash. (M13: the client
  needed no buffering after all: it keeps ClientHello1's bytes and makes
  its transcript when a HelloRetryRequest or ServerHello names the suite,
  one transcript per candidate, §3.12 "As implemented (M13)".) Both paths are checked
  against RFC 8448 §5 and dimpl's HelloRetryRequest handshakes. What the
  cookie must bind is listed under §3.9 ("Cookie binding for DTLS 1.3").
- **`Transcript12` is a separate type** for DTLS 1.2: each message is
  hashed with its 12-byte DTLS header as if unfragmented (RFC 6347
  §4.2.6), and HelloVerifyRequest and HelloRequest are refused. `add`
  takes the sender: the first message must be the client's ClientHello, a
  second ClientHello is refused, and each sender's `message_seq` must
  increase (the two sides count apart, RFC 6347 §4.2.2). It keeps
  only the hash: a DTLS 1.2 client CertificateVerify is a signature over
  the handshake messages themselves (RFC 5246 §7.4.8), so the 1.2 state
  machine (M11) keeps those bytes when it requests a client certificate.
- **Extended master secret only.** `MasterSecret12::extended` (RFC 7627
  §4) is the only way to derive a DTLS 1.2 master secret; the RFC 5246
  §8.1 derivation from the hello randoms is not provided. Checked: RFC 9846
  §9.3 is "Protocol Invariants" and says nothing about EMS (it only renames
  it "extended_main_secret", Appendix D); RFC 9325 §3.5 (BCP 195) says
  "TLS 1.2 implementations MUST support the extended_master_secret
  extension"; RFC 7627 §5.2 lets a server abort when the client does not
  offer it; and the server requires it (§2). A legacy mode would need a
  new decision by the owner and a new function.
- DTLS 1.2 exporters refuse an empty label (`InvalidLabel`) and the PRF
  labels the protocol uses ("client finished", "server finished", "master
  secret", "key expansion", "extended master secret"; `ReservedLabel`),
  which RFC 5705 §4 warns about.
- Every output is bounded to 65535 bytes (the `uint16` length of
  `HkdfLabel`), the PRF included, so no call can be asked for unbounded
  work.
- `KeyError` is `InvalidLabel`, `ReservedLabel`, `ContextTooLong`,
  `OutputTooLong`, `InvalidLength { what: Input, len }` (a hash of the
  wrong function, a secret of the wrong size, a message over `2^24 - 1`
  bytes), `InvalidSuite` (parts that do not match the code point),
  `WrongState(Misuse)`, `EpochExhausted`, `BadFinished` and `Crypto`.
  `Input` and `Misuse` are small `#[non_exhaustive]` enums, so no error
  text is API.
- No fuzz target: nothing in the crate parses network input (the
  transcript hashes bodies the codec has framed; Finished values are only
  compared). Property tests cover the length checks with arbitrary input.

### 3.11 `dtls13-cert`

**Responsibility.** Choose the server's certificate and key for a ClientHello;
verify client certificates (and, later, server certificates on the client
side). Defines the traits; provides a default verifier on rustls-webpki behind
the `webpki` feature (default).

**Pure or stateful.** Stateless traits; implementations hold immutable
configuration (roots, chains).

**Implements.** RFC 8446 §4.2.3 (signature_algorithms and
signature_algorithms_cert), §4.2.4 (certificate_authorities), §4.3.2
(CertificateRequest), §4.4.2 (Certificate), §4.4.3 (CertificateVerify content:
64 spaces, context string, 0x00, transcript hash); RFC 5246 §7.4.4, §7.4.8
(1.2 CertificateRequest and CertificateVerify); RFC 8422 §5.1.3 (Ed25519 in
1.2). See §6 of this document.

**API sketch.**

```rust
pub struct CertifiedKey {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<dyn SigningKey>,
    // The encoded Certificate message body is built once and shared by all sessions.
}
pub trait ResolvesServerCert: Send + Sync + core::fmt::Debug {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>>;
}
pub struct ClientHelloInfo<'a> { pub server_name: Option<&'a str>, pub alpn: &'a [&'a [u8]], pub signature_schemes: &'a [SignatureScheme], pub version: Version }

pub trait ClientCertVerifier: Send + Sync + core::fmt::Debug {
    fn offer_client_auth(&self) -> bool { true }
    fn client_auth_mandatory(&self) -> bool;
    fn root_hint_subjects(&self) -> &[DistinguishedName];
    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, CertError>;
    fn verify_signature(&self, version: Version, message: &[u8], cert: &CertificateDer<'_>, scheme: SignatureScheme, sig: &[u8]) -> Result<(), CertError>;
    fn supported_schemes(&self) -> &[SignatureScheme];
}
#[cfg(feature = "webpki")]
pub struct WebPkiClientVerifier { /* roots, CRLs, mandatory flag, provider */ }
pub trait ServerCertVerifier: Send + Sync + core::fmt::Debug { /* client side, later */ }
```

**Error model.** `CertError`: `BadEncoding`, `UnknownIssuer`, `Expired`,
`NotValidYet`, `Revoked`, `BadSignature`, `UnsupportedSignatureScheme`,
`NotValidForName`, `Other(Arc<dyn std::error::Error + Send + Sync>)`, each
mapped to the alert RFC 8446 §6.2 names (bad_certificate, unknown_ca,
certificate_expired, certificate_revoked, decrypt_error, ...).

**As implemented (M7).** Differences from the sketch above, and why:

- **`CertifiedKey` checks itself.** `CertifiedKey::new(chain, key)` (or
  `from_der` with the provider) refuses an empty chain, a key that is not
  the end-entity certificate's (public key or scheme differ), a key usage
  without digitalSignature (RFC 8446 §4.4.2.2) and any key other than
  ECDSA P-256, ECDSA P-384 or Ed25519; the fields are private behind
  accessors. It encodes the Certificate body of both versions (DTLS 1.3
  with an empty context and no entry extensions; DTLS 1.2) once. The
  validity of the server's own certificate is not checked: it is
  configuration.
- **`ClientHelloInfo`** is `#[non_exhaustive]` with `new(version,
  signature_schemes)` and `with_*` setters, and also carries
  signature_algorithms_cert, supported_groups and
  certificate_authorities; the version is the codec's `DtlsVersion`.
  `CertifiedKey::suitability` decides whether a key fits and how well
  (`Suitability { chain_advertised, known_authority }`, ordered): the
  key's scheme must be in signature_algorithms and usable in the version;
  in DTLS 1.2 an ECDSA key's curve must be in supported_groups (RFC 8422
  §5.3; Ed25519 is not a NamedCurve and is not checked); the chain's
  signatures are compared with signature_algorithms_cert (else
  signature_algorithms), and a chain the client did not advertise is a
  fallback (RFC 8446 §4.4.2.2), refused only if it uses SHA-1 the client
  did not advertise. A certificate signature is mapped to a scheme with
  the issuer's key when the chain holds the issuer (a P-384 issuer signing
  with SHA-256 has no TLS 1.3 scheme) and by the hash alone for the last
  certificate, whose issuer is not sent; RSASSA-PSS certificate
  signatures are never taken as advertised (their hash is in parameters
  the crate does not read). `choose_key` picks the best, the earliest on a
  tie; `StaticCertResolver` and `SniCertResolver` use it. The SNI map
  compares names without ASCII case and trailing dot, gives unknown names
  and a missing server_name the default keys (if any), refuses IP
  addresses, and with `webpki` checks that each certificate covers its
  name.
- **A small DER reader, `CertInfo`**, reads the key type, public key,
  signature algorithm, issuer, subject and key usage, for the checks
  above, for the client's key type and for CertificateVerify (rustls-webpki
  does not expose them). It is strict about the DER framing (definite
  minimal lengths, single-byte tags, nothing left over, inner and outer
  algorithms equal, one key usage, zero unused bits in it) and validates
  nothing else: the serial number is only required to be non-empty and
  the validity is not read (rustls-webpki checks those). It is the crate's parsing surface,
  so the crate denies the parsing lints of §3.4 and has the fuzz targets
  `cert_parse` and `cert_verify`.
- **Signatures**: `tls13_signed_content(side, transcript_hash)` builds the
  RFC 8446 §4.4.3 content (`Side` mirrors `dtls13_keys::Side`; cert is at
  the level of keys and does not depend on it);
  `dtls12_server_key_exchange_content` the RFC 8422 §5.4 one; a DTLS 1.2
  CertificateVerify signs `handshake_messages` as they are (RFC 8422
  §5.8), which the handshake layer must keep in the single-fragment form
  of RFC 6347 §4.2.6, since Ed25519 signs the messages, not a hash.
  `verify_signature` checks the scheme was offered and is usable in the
  version (`usable_for_handshake`: never SHA-1, MD5, SHA-224 or DSA; no
  RSASSA-PKCS1-v1_5 in DTLS 1.3), that it fits the end-entity key, then
  the signature. `ClientCertVerifier::verify_signature` takes the
  `DtlsVersion` and the whole signed content.
- **DTLS 1.2 curves and hashes.** In DTLS 1.2 the ECDSA code points name a
  hash, not a curve (RFC 8446 §4.2.3: "implementations MUST be prepared to
  accept a signature that uses any curve that they advertised"). Verifying
  follows that: `dtls13-crypto` gained `SignatureVerifier::verify_dtls12`
  (default: `verify`), which takes the curve from the key, and the aws-lc-rs
  provider verifies P-256 and P-384 keys with SHA-256 or SHA-384 there;
  `verify_signature` uses it for DTLS 1.2 and lets
  ecdsa_secp256r1_sha256 and ecdsa_secp384r1_sha384 fit any P-256 or P-384
  key. DTLS 1.3 stays strict. Signing does not: aws-lc-rs signs P-256 only
  with SHA-256 and P-384 only with SHA-384 (no other signing algorithms,
  and `sign_digest` requires the key's own hash), so a server's P-384 key
  in DTLS 1.2 still needs a client that offers ecdsa_secp384r1_sha384.
  Chain signatures are mapped the same way for ranking: in DTLS 1.2 a
  P-384 issuer signing with SHA-256 counts as ecdsa_secp256r1_sha256.
- **`WebPkiClientVerifier`** (builder: `allow_unauthenticated`,
  `never_request`, `without_root_hints`, `with_crls`,
  `only_check_end_entity_revocation`, `allow_unknown_revocation_status`,
  `enforce_revocation_expiration`, `with_extra_chain_algorithms`) uses
  rustls-webpki 0.103 without its own crypto backends: the chain's
  signatures go through the provider for ECDSA P-256 / SHA-256, ECDSA
  P-384 / SHA-384 and Ed25519 (other pairs, RSA CAs among them, are
  unsupported_certificate unless the user adds algorithms). The client's
  own key must be one of the provider's three types (RSA client keys are
  always refused, as rproxy requires), and its key usage, if present, must
  allow digitalSignature: rustls-webpki checks the end entity's extended
  key usage but not its key usage (review of the M7 pull request). The extended key usage must allow
  id-kp-clientAuth when present (absent is accepted, RFC 5280
  §4.2.1.12). With CRLs, an uncovered certificate is refused by default
  and an expired CRL is accepted by default (as rustls). Root subjects
  are the hints, as whole DER `Name`s, without duplicates.
  `root_hint_subjects` returns an owned `DistinguishedNameBuf` (the
  codec's `DistinguishedName` borrows). `ClientCertVerified` is a marker
  made by `assertion()`.
- **Errors.** Beyond the sketch: `CertificateRequired`
  (certificate_required; `alert_for(Dtls12)` gives handshake_failure),
  `UnknownRevocationStatus` and `ExpiredRevocationList`
  (certificate_unknown), `BadChainSignature` (bad_certificate, RFC 8446
  §6.2: "contained signatures that did not verify correctly"; `BadSignature`
  is the CertificateVerify's, decrypt_error), `UnsupportedSignatureScheme`
  (illegal_parameter), `UnsupportedSignatureAlgorithm`,
  `UnsupportedCertificate` and `InvalidPurpose` (unsupported_certificate),
  `NameConstraintViolation` and `InvalidCertificate(&str)`
  (bad_certificate), `AccessDenied`, `Crypto` (internal_error), and
  `Config(ConfigError)` with `Disposition::Refused`. `Other` holds an
  `OtherError` (an `Arc`, equal by pointer) so that `CertError` stays
  `Clone` and `PartialEq`.
- **Dependencies**: `rustls-pki-types` is required (the traits use its
  `CertificateDer` and `UnixTime`; re-exported as `dtls13_cert::pki_types`),
  `rustls-webpki` is optional behind `webpki` (default). The facade gains
  the `webpki` feature (default) and `dtls13::cert`. deny.toml needed no
  new licence (rustls-webpki and untrusted are ISC). Without `webpki`,
  `SniCertResolver::add` does not check that a certificate covers its
  name.
- **`ServerCertVerifier`** (the client side) is not defined yet: it comes
  with the client (M13). As implemented (M13): `ServerCertVerifier` with
  `verify_server_cert(end_entity, intermediates, &ServerName, now)`,
  `verify_signature(version, message, end_entity, scheme, signature)` and
  `supported_schemes()` (the client's signature_algorithms), and the
  marker `ServerCertVerified`. `WebPkiServerVerifier` (feature `webpki`;
  builder: `with_crls`, `only_check_end_entity_revocation`,
  `allow_unknown_revocation_status`, `enforce_revocation_expiration`,
  `with_extra_chain_algorithms`) shares the path building of
  `WebPkiClientVerifier` (one `verify_path`, the same provider
  algorithms, CRLs and error mapping) with `KeyUsage::server_auth()`
  (id-kp-serverAuth; no extended key usage is accepted, RFC 5280
  §4.2.1.12), then rustls-webpki's `verify_is_valid_for_subject_name`:
  a DNS name against the DNS names (wildcards for one label, no case),
  an IP address against the IP address names, never the subject's common
  name. The server's key must be one of the provider's three types (it
  signs the CertificateVerify; RSA server keys are refused, §2), with
  digitalSignature if key usage is present. Public CAs sign with RSA:
  `with_extra_chain_algorithms` takes rustls-webpki's RSA algorithms for
  the chain (the test shows it with aws-lc-rs's RSA). `danger::AcceptAnyServerCert`
  accepts any certificate of a supported key type for any name and time
  (what webrtc-rs's `insecure_skip_verify` does, which rproxy-api offers)
  but still checks the server's signature with it. The name-check
  fixtures come from a second script, `tests/fixtures/generate-names.sh`
  (a root of its own; a server with IP address names, one named only by
  its common name, one for client authentication only, one without
  extended key usage), so the earlier fixtures stay as they were.
- **Tests**: RFC 8448 §3 signs with rsa_pss_rsae_sha256 and a 1024-bit
  key, which no provider here verifies; the test checks the PSS encoding
  of our content against the RSA output computed by a script
  (`tests/vectors/tools/rfc8448_pss.py`). The test PKI is generated by
  OpenSSL with explicit algorithms and 100-year validity
  (`tests/fixtures/generate.sh`); the tests pass their own time.

Left to the handshake layer (TODO for M8 and M11): send missing_extension
when a DTLS 1.3 ClientHello has no signature_algorithms and a certificate
is needed (RFC 8446 §4.2.3); send handshake_failure when no key fits;
build the CertificateRequest from `supported_schemes`,
`root_hint_subjects` and, for DTLS 1.2, `DTLS12_CLIENT_CERTIFICATE_TYPES`;
handle an empty client Certificate with `client_auth_mandatory`
(`CertError::CertificateRequired`); go on with an unauthenticated client
only after an empty Certificate or an error of `verify_client_cert` when
authentication is not mandatory (RFC 8446 §4.4.2.4), never after an error
of `verify_signature`: a CertificateVerify that fails always ends the
handshake with decrypt_error (RFC 8446 §4.4.3); require an empty
certificate_request_context in the main handshake; ignore the
CertificateEntry extensions it did not request; keep the DTLS 1.2
handshake messages for the client's CertificateVerify; pass the current
time to `verify_client_cert`; keep the verified chain for
`peer_certificates()`.

### 3.12 `dtls13-handshake`

**Responsibility.** The sans-I/O handshake state machines, the stateless
acceptor, and the connection object users drive. It composes the other crates
and owns the protocol logic: version and parameter negotiation, HRR/HVR,
flights, key installation, ACKs, KeyUpdate, alerts, close.

**Pure or stateful.** Stateful. Every input is a method call with `now`; every
output is polled. No clock, no sockets, no threads, no async.

**Implements.** RFC 9147 §5 (all of it), §6, §7, §8, §10, §11; RFC 8446 §2,
§4.1, §4.2, §4.3, §4.4, §4.6.3, §6, §9.2 (mandatory extensions), §9.3; RFC
6347 §4.2; RFC 5246 §7.4; RFC 8422 §5; RFC 7627 §5.2; RFC 6066 §3; RFC 7301
§3.2; RFC 8449 §4; RFC 10024 §4. Details in §4 and §5 of this document.

Left to this crate by the record layer (TODO for M8, see §3.7 "As
implemented (M5)"): move to new sending keys only once the KeyUpdate and
every earlier message are acknowledged (RFC 9147 erratum 8047; the record
layer keeps only two write epochs); install the peer's next read keys
when its KeyUpdate arrives and only one at a time (the epoch-3 keys of a
client once its epoch-2 records are in use); call `refuse_unprotected`
when the handshake no longer needs epoch 0; end the grace period of old
read keys with `retire_read`; close the connection on a fatal record
error, sending its alert if any.

Left to this crate by the fragment layer (TODO for M8, see §3.8 "As
implemented (M6)"): pass each fragment's `Protection` (unprotected for
DTLS 1.3 epoch 0 and DTLS 1.2 epoch 0); call
`Reassembler::refuse_unprotected` as soon as every message the peer may
still send is protected (a DTLS 1.3 server once it has the last
ClientHello; a DTLS 1.3 client once a ServerHello that is not a
HelloRetryRequest was delivered; a DTLS 1.2 endpoint once its state
machine accepts the peer's ChangeCipherSpec, that is after every earlier
message of the peer's flight was popped, never on the mere arrival of a
ChangeCipherSpec record, which is unprotected and may be forged or
reordered); take the implicit
acknowledgement of our flight from `has_started` (protected fragments)
or, for an unprotected peer flight, from the first message `pop`
delivers, never from an unprotected fragment alone; acknowledge a record
that carried unprotected fragments only once its messages were delivered
(an unprotected message may still be discarded, and the peer never
resends acknowledged bytes); treat `Push::Old` as a retransmission of the
peer's previous flight only for messages of a flight we already answered;
use `FlightConfig::dtls12` for DTLS 1.2 flights.

Checks left to this crate by the codec (TODO when the state machines are
written): `pre_shared_key` must be the last extension of a ClientHello, and
servers MUST check that and fail with illegal_parameter (RFC 8446 §4.2.11),
even though PSK is not supported; which extensions may appear in
which message (RFC 8446 §4.2 table); the version-dependent minimums (DTLS
1.3 ClientHello extensions, an empty `legacy_cookie`, one ALPN name from a
server); a record without a connection ID when one was negotiated.

**API sketch.** See §4.

**Error model.**

```rust
#[non_exhaustive]
pub enum Error {
    /// The peer sent something wrong; we sent (or would send) this alert.
    PeerMisbehaved { alert: AlertDescription, reason: &'static str },
    /// The peer sent a fatal alert.
    AlertReceived(AlertDescription),
    HandshakeTimeout,
    Certificate(CertError),
    NoCommonParameters(&'static str), // handshake_failure / protocol_version / no_application_protocol
    MemoryLimit,                      // a configured bound would be exceeded
    Closed,
    Config(&'static str),
    Crypto(CryptoError),
}
impl std::error::Error for Error {}
```

A record that fails deprotection, a replay or a datagram from the wrong epoch is
**not** an error: it is dropped and counted (`Connection::stats()`), as RFC 9147
§4.5.2 recommends.

**As implemented (M8).** Differences from §4 and the sketch above, and
why. (M8 came in two pull requests: the acceptor and the server, then
client certificates and KeyUpdate.) The rules were checked against the RFC texts (RFC 9147
§5 to §8; RFC 8446 §4, §5.1, §6; RFC 9846 §4.2; RFC 6066 §3; RFC 7301
§3.2; RFC 8449 §4; fetched 2026-12-09) and RFC 9147's errata (as in §3.7).

- **Acceptor API.** `Acceptor::new(chooser, policy)` cannot fail;
  `Acceptor::with_config(Arc<ServerConfig>, policy)` for one
  configuration (`ChooseConfig` is implemented for `Arc<ServerConfig>`),
  `with_time_provider` for its own wall clock (cookie timestamps).
  `accept(&mut self, now, &ClientAddress, &[u8], out) -> Accept`: the
  peer is dtls13-cookie's `ClientAddress` (IP and port, Q10), the datagram
  is not changed. `&mut self` because the acceptor keeps a 16 KiB scratch
  buffer and refreshes its cookie keys (`CookieKeys::refresh`) on every
  call; one acceptor per receive loop, as §4.3 shows. `ChooseConfig` sees
  dtls13-cert's `ClientHelloInfo`.
- **`CookiePolicy::{Always, WhenNeeded}`**, not `Never`: a server that
  skips the cookie exchange still needs a HelloRetryRequest when the
  client sent no acceptable key share, and only a cookie keeps that
  stateless, so both variants hold `CookieKeys`. With `WhenNeeded` and an
  acceptable share the connection starts at once, with the anti-
  amplification budget of §5.2 until its handshake completes (its timer
  is not armed while the budget holds its flight back; the client's
  datagrams, ACKs included, extend the budget).
- **`Accept::{Reply(n), New { conn, hello }, Drop(DropReason)}`**;
  `Pending` comes with the pool of milestone M10 (it did: §7, "As
  implemented (M10)"). Until then a fragmented
  ClientHello (or one over 16 KiB) is dropped (`DropReason::Fragmented`),
  and X25519MLKEM768 is not in the default groups (`DEFAULT_GROUPS`:
  X25519, secp256r1, secp384r1); it can be configured for hellos that fit
  one datagram. `AcceptedHello` carries the server name, the negotiated
  ALPN and whether the cookie validated the address.
- **Routing a retransmitted ClientHello2.** §4.3 sends every ClientHello
  datagram to the acceptor. A ClientHello2 retransmitted after the
  connection exists carries a valid cookie, so the acceptor would make a
  second connection with another ServerHello, and the client, which
  answers only the first, would hang. So `Acceptor::client_hello_random`
  (cheap, no allocation) and `ServerConnection::client_random` tell the
  router whether a ClientHello belongs to an existing connection: same
  random, to the connection (which resends its flight, rate-limited:
  RFC 9147 §5.8.1 case 3, and anyone can replay the hello); another
  random, to the acceptor (RFC 9147 §5.11, a new association; the
  connection also reports `Event::NewAssociationRequested` once if it
  gets one). The tests' router (`tests/common`) does exactly this, and
  §4.3 shows it. Since M9 `Acceptor::route` makes the decision (§3.13,
  "As implemented (M9)"); a router that uses it never hands such a
  ClientHello to the connection, so `NewAssociationRequested` only
  reaches routers that send everything to the connection first. The
  event stays for them (removing it would gain nothing).
- **Replacing an existing connection** (review of the M8 pull request).
  Under `CookiePolicy::WhenNeeded` a ClientHello with an acceptable share
  gives a connection without a cookie, so anyone who spoofs a live
  client's address could make one. RFC 9147 §5.11 forbids destroying the
  existing association before the client "has demonstrated reachability".
  `AcceptedHello::may_replace_existing()` (true only with a validated
  address) says whether a new connection may replace one of the same
  address, and `Acceptor::accept_requiring_cookie` (for addresses that
  have a connection) always asks for a cookie, so it never returns an
  unvalidated connection: a genuine client gets a HelloRetryRequest and
  comes back validated. The choice for a router that uses plain `accept`
  anyway: drop the unvalidated new connection and keep the old one (not a
  second, pending connection per address: records of the two could not
  be told apart without trial decryption).
- **What is answered before validation.** Only a HelloRetryRequest and
  the illegal_parameter of an invalid cookie (§5.7), with
  `CookiePolicy::Always`. Under `CookiePolicy::WhenNeeded` a hello taken
  without a cookie that cannot be served (no common parameters, a bad key
  share) gets its alert at once, towards an address that is not
  validated: at most 15 bytes, on a network the operator declared free of
  amplification concerns. A ClientHello that
  breaks a rule (legacy_cookie not empty, compression, missing
  extensions, pre_shared_key not last, a share for an unlisted group, a
  bad host name) still gets a HelloRetryRequest if a suite can be chosen;
  ClientHello2 repeats the fault and gets its alert once the address is
  validated. So the MUST-abort alerts of RFC 9147 §5.3 and RFC 8446
  §4.1.2, §4.2.11 and §9.2 are sent, and with `CookiePolicy::Always`
  never towards an unvalidated address. Without a common suite there is nothing to put in a
  HelloRetryRequest: dropped (`DropReason::NoCommonParameters`). A hello
  that does not decode cannot show its cookie, so even a ClientHello2 is
  dropped then (the codec itself refuses duplicate key shares and a
  record_size_limit below 64).
- **The HelloRetryRequest is a function of the cookie.** `legacy_version`
  DTLS 1.2, an empty `legacy_session_id_echo` (RFC 9147 §5), the suite,
  then supported_versions, key_share (only when a group is requested) and
  cookie, in that order; ClientHello2 echoes the cookie, so the server
  rebuilds the same bytes for `Transcript::after_hello_retry`. The group:
  the server's most preferred group the client lists; a key_share
  request only if the client sent no share for it (§7.3; RFC 8446 §4.1.4
  forbids asking for a group that has a share). The cookie's `extra` is a
  16-byte digest (the suite's hash) of what ClientHello2 must repeat (RFC
  8446 §4.1.2: everything but key_share, early_data, cookie,
  pre_shared_key and padding): a ClientHello2 that changes its random,
  suites or any other extension gets illegal_parameter. RFC 8446 §4.1.2
  makes this the client's MUST; checking it statelessly costs 16 bytes
  of cookie.
- **Sequence numbers after a stateless HelloRetryRequest** (§5.1 and §12
  said "to verify"). RFC 9147 has no rule. The HelloRetryRequest is
  `message_seq` 0 (RFC 9147 §5.2: "The first message each side transmits
  in each association always has message_seq = 0") and the ServerHello
  `message_seq` 1, as in the dimpl capture. Its record reuses
  ClientHello1's record sequence number and the ServerHello's record
  ClientHello2's (`advance_write_seq(0, ..)`), as RFC 6347 §4.2.1 asks of
  DTLS 1.2; any number is valid for the client, and this keeps the
  server's epoch-0 numbers unique without state. OpenSSL 4.1.1 does the
  same as a server (checked in M9: its HelloRetryRequest has record
  number 0, its ServerHello record number 1, those of ClientHello1 and
  ClientHello2), and its client takes ours.
- **Reply sizes.** For every realistic hello (with a key share, the
  dimpl capture) the HelloRetryRequest is smaller than the ClientHello.
  A hello without any key share gets a HelloRetryRequest with a
  key_share request that can be a few bytes longer than a minimal hello,
  so the rule enforced is RFC 9147 §5.1's: at most three times the
  datagram (`DropReason::Amplification` otherwise); the tests check both.
- **No allocation before a valid cookie**: the hello's lists are read
  into fixed arrays (the first 64 signature schemes, 32 groups, 16 key
  shares, 32 ALPN names, 32 CA names; the rest of a longer list is
  ignored), `Hash(ClientHello1)` and the binding digest are one-shot
  hashes over the scratch buffer, and the cookie is minted on the stack.
  A counting-allocator test checks the HelloRetryRequest, alert and drop
  paths.
- **The server's flight** (RFC 9147 §5.7): ServerHello (epoch 0), then
  EncryptedExtensions (an empty server_name when the client sent one, RFC
  6066 §3; the selected ALPN protocol, the server's first that the client
  offers, RFC 7301 §3.2; record_size_limit when the client sent one, RFC
  8449 §4), Certificate (the `CertifiedKey`'s shared `Arc` body),
  CertificateVerify and Finished in epoch 2, with `FlightConfig::dtls13`.
  The application traffic secrets are derived at once; the epoch-3 keys
  are installed when the client's Finished verifies (read keys then,
  dtls13-record: only once the client's epoch-2 records are in use; write
  keys then too, so no 0.5-RTT data). Cipher suite and group follow the
  server's preference (§7.4).
- **Fragment and record rules of §3.7 and §3.8, as applied.** Fragments
  carry their `Protection`. The reassembler refuses unprotected fragments
  from the start (the connection is made from the last ClientHello), so
  `Push::Old` of an epoch-0 fragment can only be a retransmitted
  ClientHello. The implicit acknowledgement of the server's flight comes
  from `has_started` (protected fragments only). A protected record is
  acknowledged only when none of its fragments was dropped; an
  out-of-order fragment, every post-handshake record and the client's
  final flight are acknowledged at once, anything else after a quarter of
  the timer (§7.1). ACKs go in the highest write epoch (§7), so the final
  ACK is in epoch 3 and names epoch-2 records. `refuse_unprotected` is
  called on the record layer when the client's Finished verifies. The
  client's epoch-2 keys are retired (`retire_read`) after
  `final_flight_linger` (240 s: twice the MSL, RFC 9147 §5.8.1); until
  then a retransmitted final flight is acknowledged again. Epoch 1 (early
  data) is never installed, so 0-RTT records are dropped as unknown
  epoch; application data of epoch 3 before the client's Finished is
  dropped the same way (RFC 9147 §5.8.1: "discard or buffer").
- **No resend hint from early epoch-3 records.** RFC 9147 §5.8.1 lets
  an endpoint take application data of a new epoch before the peer's
  Finished as a sign of loss and "retransmit their final flight
  immediately". For the server this does not help: a client sends in
  epoch 3 only after it received the server's whole flight, so resending
  that flight would not recover the client's lost Finished, which the
  client resends on its own timer. Such records are dropped as of an
  unknown epoch (review of the M8 pull request).
- **Unprotected input is never trusted.** An epoch-0 ACK's contents are
  never applied; it only counts as a hint to resend (rate-limited with
  `on_peer_retransmit`), which is what a client that sees
  EncryptedExtensions before the ServerHello sends (RFC 9147 §7.1, the
  empty ACK; the simulator's Figure 12 test takes this path). An epoch-0
  alert is ignored and counted (`Stats::unprotected_ignored`): anyone who
  knows the addresses could send one. The cost: a client that fails on
  the ServerHello itself (before it has keys) is noticed only at the
  handshake deadline.
- **Checks left by the codec (§3.12 TODO)**, done here: pre_shared_key
  last (illegal_parameter), an empty legacy_cookie, supported_groups and
  key_share both present (missing_extension), shares only for listed
  groups, signature_algorithms present (missing_extension), a host name
  in server_name (ASCII letters, digits, '-', '.', '_', no trailing dot,
  one per list). Finished must end its record (RFC 8446 §5.1:
  unexpected_message), checked per record.
- **Errors and events.** `Error` as sketched plus `Record` (a fatal
  record error), `Internal`, `Crypto`, the refused local calls
  (`Closed`, `NotEstablished`, `PayloadTooLarge`, `BufferTooSmall`,
  `KeysExhausted`, `Config`), with `Disposition::{Fatal, Refused}` and
  `alert()`. Peer errors carry their alert (`PeerMisbehaved`,
  `NoCommonParameters`); a fatal alert is queued once (RFC 9147 §5.10).
  After a failure the connection takes nothing more, so the "new alert if
  the offending record is received again" of RFC 9147 §5.10 is left to
  the application, which drops a failed connection. Also
  `KeyUpdateTimeout`, `KeyUpdateInProgress`, `EpochsExhausted`;
  `Event::KeyUpdated { direction, epoch }`.
- **Close.** `close()` queues close_notify and ends the connection in
  both directions (no half-close); a received close_notify gives
  `Event::PeerClosed` and is answered with one (RFC 8446 §6.1); records
  of the same datagram numbered after it are dropped (RFC 9147 §5.10);
  user_canceled is ignored; every other alert is fatal (RFC 8446 §6).
- **Configuration.** `ServerConfig::builder()` (feature `aws-lc-rs`,
  default) or `builder_with_provider`; MTU 1200 by default
  (`ServerConnection::set_mtu` for path MTU changes: retransmissions use
  smaller, overlapping fragments); `TimeProvider` returns the time since
  the Unix epoch.
- **Client certificates** (the TODO list of §3.11). With a
  `ClientCertVerifier` that offers client authentication or makes it
  mandatory (`ServerConfigBuilder::with_client_cert_verifier`; a
  mandatory verifier is always asked, whatever `offer_client_auth` says,
  so no client completes unauthenticated against it), the flight has a
  CertificateRequest after EncryptedExtensions: an empty context, the
  verifier's `supported_schemes` as signature_algorithms (RFC 8446
  §4.3.2: "MUST be specified") and its `root_hint_subjects` as
  certificate_authorities (left out when there are none). The client's
  Certificate must have the empty context (illegal_parameter); its
  CertificateEntry extensions are ignored. An empty Certificate ends the
  handshake with certificate_required when authentication is mandatory
  and goes on unauthenticated otherwise (RFC 8446 §4.4.2.4); a chain that
  `verify_client_cert` refuses, at the time of the configuration's
  `TimeProvider`, ends it with the verifier's alert when mandatory and
  leaves the client unauthenticated otherwise. The CertificateVerify is
  always checked (`verify_signature`, the content of
  `tls13_signed_content(Client, ..)`), also after a refused chain, and
  any failure ends the handshake (decrypt_error, or illegal_parameter for
  a scheme that was not offered; RFC 8446 §4.4.3). `peer_certificates()`
  returns the chain only when it was accepted and its CertificateVerify
  verified. A client that skips the Certificate or the CertificateVerify
  gets unexpected_message. Post-handshake authentication stays out (§2).
- **KeyUpdate** (RFC 8446 §4.6.3, RFC 9147 §8). The client's KeyUpdate
  must be completed by a record of the client's current epoch, and no read
  epoch may be waiting (an earlier KeyUpdate whose keys the client has not
  used): otherwise unexpected_message (RFC 9147 §8 forbids a new
  KeyUpdate before the previous one is acknowledged, and the client moves
  only after the ACK). The server then installs the client's next read
  keys at once (the record layer keeps the old ones until the new ones are
  used, §8) and reports `Event::KeyUpdated { direction: Receiving, .. }`.
  The old read epoch is retired `old_epoch_linger` (120 s, one MSL,
  §4.2.1) after the client's first record in the new one. The server's own
  KeyUpdate (`key_update(now, request_peer)`; the sketch had no `now`) is
  its own flight and retransmission timer (§5.8.4) in the current epoch,
  with the next `message_seq` (§5.2: not reset); the server moves to the
  next epoch only once it is acknowledged (§8 and erratum 8047), reports
  `KeyUpdated { direction: Sending, .. }`, and refuses a second update
  meanwhile (`Error::KeyUpdateInProgress`). Unacknowledged after the
  retransmission limit: `Error::KeyUpdateTimeout`. update_requested is
  always answered (RFC 8446 §4.6.3, MUST), but the answer is owed rather
  than sent at once while a KeyUpdate of the server is unacknowledged
  (it follows the ACK) or while the last answer is younger than
  `key_update_answer_interval` (1 s; §5.8, the rate limit on the peer's
  KeyUpdates); several requests in that time get one answer, and the
  client's own new keys are taken every time. It is ignored, as §8 says
  for the epoch limit ("SHOULD instead ignore the "update_requested"
  flag"), when the next epoch would pass `2^48 - 1` or no `message_seq`
  is left (erratum 8048: it must not wrap; `key_update` is refused then,
  with `Error::EpochsExhausted`). Application data stops
  `KEY_UPDATE_RESERVE` (32) records before an epoch's AEAD limit
  (`Error::KeysExhausted`, refused, and a KeyUpdate starts), so the
  KeyUpdate's retransmissions and the ACKs owed while it waits for its
  ACK can still be sealed in the old epoch; if even the reserve runs out
  the connection fails with the record layer's `KeyExhausted` (no alert
  can be sealed in that epoch).
  The server starts a KeyUpdate by itself when the record layer advises
  one (`needs_key_update` at 2^23 records sealed,
  `should_request_key_update`, with update_requested, at half the
  integrity limit; §4.5.3). `Error::EpochsExhausted` past `2^48 - 1`.
- **ACK epochs after the handshake** (a deviation from erratum 8108 as
  worded). RFC 9147 §7 restricts the ACK's epoch "During the handshake";
  after it, the two directions change epochs independently, so a client
  that updated less often than the server can only acknowledge the
  server's KeyUpdate from a lower epoch (and the other way round). The
  reported erratum 8108 would forbid that and deadlock such updates. So
  an ACK protected with application keys (epoch 3 and up) may name
  records up to the server's current write epoch (the peer can only
  acknowledge what the server sent; above that, still illegal_parameter),
  and the server's ACKs after the handshake name every recorded record
  (`AckTracker::write_ack` with no epoch bound). Note for interop: a peer
  that applies erratum 8108 literally after the handshake would refuse
  such an ACK when the client's epoch is ahead of the server's; dimpl
  0.9 does not.
  During the handshake, and for epoch-2 ACKs, the rule stays strict
  (`AckEpochTooHigh`, illegal_parameter). The erratum's aim (an
  unprotected ACK must not touch encrypted epochs) is kept: unprotected
  ACKs are never applied.
- **The simulator** (`dtls13-sim`, §9.2) has no dependencies: an
  `Endpoint` returns each datagram with the index of the endpoint it goes
  to, so one server endpoint (the acceptor and its connections) can serve
  many clients; per link loss, a drop list, duplication, delay and jitter,
  an MTU that changes over time and corruption; an `Interceptor` for
  forgeries; a `Trace` with a digest. ECDSA signatures differ in length
  between runs (DER), so a seed replays to the same trace only with an
  Ed25519 server key; the tests check that.
- **Interop.** dimpl 0.9.0's DTLS 1.3 client completes handshakes with
  this server (checked by hand, `tests/README.md`); OpenSSL 4.1 came with
  M9 (§3.13 and §9.5, "As implemented (M9)").

**As implemented (M11): the DTLS 1.2 server.** The rules were checked
against the RFC texts (RFC 6347 §4.1, §4.2; RFC 5246 §6, §7.1, §7.2,
§7.4; RFC 8422 §5; RFC 7627 §3 to §5; RFC 5746 §3, §4; RFC 7507 §3; RFC
5705 §4; RFC 5764 §4.1; RFC 8446 §4.1.3, §4.2.1; fetched 2026-12-09).

- **One `ServerConnection` for both versions.** The public type wraps the
  DTLS 1.3 state machine (`server.rs`) or the DTLS 1.2 one (`server12.rs`,
  feature `dtls12`) and forwards every call, so the application, the
  router (`Acceptor::route`) and the session table do not care which
  version a client chose. `version()` and `negotiated().version` say it;
  `key_update` on a DTLS 1.2 connection is the new
  `Error::Unsupported` (refused). Events, statistics, the idle timeout,
  `close`, `send`, `peer_certificates` and `export_keying_material` mean
  the same in both (DTLS 1.2 exports with RFC 5705 §4, where no context
  and an empty context differ; DTLS-SRTP uses no context). The connection
  is handed out boxed, so the size of the larger variant costs nothing.
- **Version negotiation** (§5.9). The acceptor reads both versions'
  facts from the ClientHello: supported_versions, and only without it
  `legacy_version` (RFC 8446 §4.2.1: with the extension present
  "servers MUST NOT use the ClientHello.legacy_version value for version
  negotiation"); DTLS 1.0 is never offered (RFC 8996). `ChooseConfig`
  sees the highest version the client offers; the chosen configuration's
  `versions()` (`with_versions`, default `DEFAULT_VERSIONS`: DTLS 1.3 and,
  with `dtls12`, DTLS 1.2) then decides: DTLS 1.3 whenever both sides
  speak it, else DTLS 1.2, else the hello is dropped before validation
  (`DropReason::UnsupportedVersion`, which replaces `NotDtls13`). A
  server that speaks DTLS 1.3 and negotiates DTLS 1.2 sets the downgrade
  sentinel in ServerHello.random (RFC 8446 §4.1.3); one that speaks DTLS
  1.2 only does not. TLS_FALLBACK_SCSV (RFC 7507 §3, new
  `CipherSuite::TLS_FALLBACK_SCSV` in the codec) from a DTLS 1.2 hello
  while the server speaks DTLS 1.3 gets inappropriate_fallback: after the
  cookie under `CookiePolicy::Always`; under `WhenNeeded` the hello is
  negotiated before any cookie, so this alert (and the other refusals
  below) can go to an unvalidated address, as for DTLS 1.3 under
  `WhenNeeded` (at most 15 bytes, the operator's choice of a network
  where amplification is not a concern).
- **The HelloVerifyRequest** (RFC 6347 §4.2.1), always with
  `CookiePolicy::Always`: `server_version` DTLS 1.0 ("SHOULD use DTLS
  version 1.0 regardless of the version of TLS that is expected to be
  negotiated"), message_seq 0, the ClientHello's record number ("MUST use
  the record sequence number in the ClientHello"), the 21-byte cookie of
  dtls13-cookie bound to the address and the fields §4.2.1 lists. An
  invalid cookie (another address, changed, expired, of another key, a
  ClientHello2 that changed its random) gets a new HelloVerifyRequest and
  no alert ("SHOULD treat it the same as a ClientHello with no cookie").
  The ServerHello after it is message 1 (RFC 6347 §4.2.2: "the
  ServerHello will have message_seq = 1") and reuses ClientHello2's
  record number, as dimpl and OpenSSL do. Nothing is allocated before a
  valid cookie (`allocation.rs`). Before validation only the
  HelloVerifyRequest is sent; a ClientHello2 that breaks a rule gets its
  alert once the cookie validated it (as for DTLS 1.3, §5.7). Under
  `CookiePolicy::WhenNeeded` the rule of M9 applies to flight 4 (two
  transmissions within three times the hello, `first_flight_bound12`);
  OpenSSL's DTLS 1.2 hello is far too small for that, so it still gets
  the HelloVerifyRequest.
- **What is negotiated.** The ECDHE_ECDSA AEAD suites of §2
  (`DEFAULT_DTLS12_CIPHER_SUITES`, `with_dtls12_cipher_suites`; separate
  from the DTLS 1.3 list, so existing configurations keep their meaning;
  a provider without DTLS 1.2 suites leaves the default at DTLS 1.3
  alone, while an explicit DTLS 1.2 without suites is a configuration
  error), by the server's preference; the server's first classical group
  (X25519, P-256, P-384: hybrid groups are TLS 1.3 only, §7.4) the client
  lists, any of them without supported_groups (RFC 8422 §5.1: the
  extension "SHOULD be sent"; without it nothing restricts the server); a
  certificate whose ECDSA curve the client lists (RFC 8422 §5.3:
  "MUST respect the client's choice of elliptic curves", checked by
  `CertifiedKey::suitability` once supported_groups was sent) and whose
  scheme the client offers (a P-384 key needs ecdsa_secp384r1_sha384,
  the aws-lc-rs signing limit of §3.11); ALPN as in DTLS 1.3. Refused,
  with their alerts once the address is validated (under
  `CookiePolicy::Always`; at once under `WhenNeeded`, see above): no
  extended_master_secret (handshake_failure, RFC 7627 §5.2, required by
  §2), a non-empty renegotiation_info (handshake_failure, RFC 5746 §3.6),
  compression methods without null (illegal_parameter, RFC 5246
  §7.4.1.2), ec_point_formats without uncompressed (illegal_parameter,
  RFC 8422 §5.1.2), a bad server_name, nothing in common
  (handshake_failure), no common application protocol.
- **The ServerHello** carries an empty session_id (no resumption, §2;
  RFC 5246 §7.4.1.3: "the session will not be cached"),
  extended_master_secret, an empty renegotiation_info when the client
  signalled secure renegotiation by the extension or by
  TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746 §3.6), ec_point_formats
  (uncompressed) when the client sent it, an empty server_name, the ALPN
  protocol and record_size_limit when the client sent one (RFC 8449 §4:
  the limit then bounds the protected records both ways).
  session_ticket, encrypt_then_mac (CBC only), heartbeat, max_fragment_length
  and **use_srtp** are not answered: DTLS-SRTP is not in scope (§2 does
  not list it, and rproxy's DTLS termination carries plain UDP payloads,
  checked in rproxy-api's source), and RFC 5764 §4.1.1 lets a server
  decline by leaving the extension out ("If the server is willing to
  accept the use_srtp extension, it MUST respond with its own"); the
  exporter is there for an application that does its own SRTP keying.
- **Flight 4** is ServerHello, Certificate (the `CertifiedKey`'s shared
  DTLS 1.2 body), ServerKeyExchange (the ECDH parameters signed with
  both randoms, RFC 8422 §5.4, `dtls12_server_key_exchange_content`),
  CertificateRequest with a client certificate verifier (certificate
  types `ecdsa_sign`, which covers Ed25519, RFC 8422 §5.5; the verifier's
  schemes usable in DTLS 1.2; its CA names) and ServerHelloDone, all
  unprotected, with `FlightConfig::dtls12` (no record cap, whole-flight
  resend, a partial fragment ends its record: §3.8, "As implemented",
  M11) and the retransmission timer of RFC 6347 §4.2.4.1. The
  server's ECDHE key pair is made before the ServerKeyExchange
  (`KxGroup::start`), and `dtls13-crypto` gained
  `KxPending::agree(&self, peer)`, which completes the exchange without
  consuming the private key (`finish` is now a provided method that calls
  it): see "taken provisionally" below.
- **The client's flight 5 is taken provisionally.** Everything the client
  sends before its Finished (Certificate, ClientKeyExchange,
  CertificateVerify, ChangeCipherSpec) is unprotected, so anyone who
  knows the addresses can forge it (§3.8, "As implemented (M6)", residual
  risk). M6 accepted that a forged message completing first would fail
  the handshake; M11 does not: **no unprotected input ends a DTLS 1.2
  connection or keeps its handshake from completing**. The rules:
  - Messages are taken in order as they complete; the first one taken
    stops the timer of flight 4 (the implicit acknowledgement comes from a
    message `pop` delivered, never from a fragment alone, §3.12).
  - A message that cannot be used (it does not decode, has an unexpected
    type before the ClientKeyExchange or where the CertificateVerify
    belongs, or a ClientKeyExchange that is not a point of the group: the
    share checks of `KxGroup::accept`) is
    **refused**: the flight starts again (a fresh reassembler from the
    flight's first message_seq, a fresh record layer, which takes keys
    once, with the epoch-0 sequence numbers carried on, the transcript of
    flight 4 again; `Stats::flight_restarts`) and the timer of flight 4
    runs again, since what answered it may have been forged. No alert is
    sent; if the handshake times out, its error is the last refusal (with
    its alert, illegal_parameter for a bad point) instead of
    `HandshakeTimeout`.
  - A fault that leaves the key exchange possible (a refused chain or an
    empty Certificate when authentication is mandatory, a
    CertificateVerify that does not verify, a ClientKeyExchange without
    the requested Certificate, a handshake message where only the
    ChangeCipherSpec may come) is **held**. The keys are derived (extended master
    secret over the session hash through the ClientKeyExchange, RFC 7627
    §3, §4; the key block, RFC 5246 §6.3), and when the client's
    Finished decrypts and verifies, it proves that the client sent every
    message of the transcript: the held fault then ends the handshake with
    its alert (decrypt_error for the CertificateVerify, handshake_failure
    for a missing certificate, since DTLS 1.2 has no certificate_required,
    `CertError::alert_for`; the verifier's alert for a refused chain), in
    epoch 0, because the server has not sent its ChangeCipherSpec. So the
    alerts of §3.11's TODO list come as before, one round trip later, and
    only for what the client really sent.
  - **The keys cover the flight only through the ClientKeyExchange.** A
    Finished that decrypts proves the messages up to it, not the
    unprotected ones after it: a forged CertificateVerify (with a bad
    signature, so held) taken before the genuine one, which was lost or
    came behind the Finished in a flight of several datagrams, made the
    genuine Finished fail to verify, and that ended the handshake with
    decrypt_error (found in review). So a decrypted Finished that does
    not verify while messages after the ClientKeyExchange were taken
    starts the flight again, like a refusal (decrypt_error is the error
    if the handshake times out); with only the messages the keys cover,
    it ends the handshake at once (decrypt_error, RFC 5246 §7.4.9).
  - A retransmission of the flight whose bytes differ from a message
    already taken (a forgery was taken first, or the copy is the forgery)
    starts the flight again from that record, until a protected record of
    the client deprotects: its keys come from the ClientKeyExchange taken,
    so from then on nothing unprotected is looked at. With the
    ClientKeyExchange key pair kept (`agree`), the genuine message meets
    the same ServerKeyExchange. A forgery costs the genuine client at most
    one retransmission of its flight.
  - The ChangeCipherSpec (one byte of value 1, RFC 5246 §7.1; anything
    else is ignored) is accepted only once every message before it was
    taken; one that arrives earlier (reordered or forged) is remembered
    and accepted then. Only then does the reassembler refuse unprotected
    fragments (§3.12's TODO), and a protected Finished that arrived before
    the ChangeCipherSpec waits in the reassembler until then
    (`dtls13-fragment` gained `Reassembler::next_ready_protection` to see
    that the next message is protected without taking it). An unprotected
    "Finished" is never taken. A protected ChangeCipherSpec is
    unexpected_message.
  - Unprotected alerts are ignored, as in DTLS 1.3 (§3.12, "As implemented
    (M8)"): a client that gives up before it has keys (for example over
    our certificate) is noticed at the handshake deadline.
  The proof is in the tests: every kind of forged message in every slot
  of the flight, a forged copy between the genuine records, a forged
  ClientKeyExchange before the genuine flight, property tests of forged
  records at any point, a forged message in the CertificateVerify slot
  with the genuine one lost or behind the Finished, 500 simulator seeds
  with forgeries (10,000 passed locally) and the fuzz target
  `server12_handshake`, which asserts that a failure only ever follows a
  protected record the fuzzer made, the passing of time, or a client
  that failed itself, whatever genuine records were withheld.
- **Flight 6** (ChangeCipherSpec in epoch 0, Finished in epoch 1) is sent
  when the client's Finished verifies (RFC 5246 §7.4.9, constant time in
  dtls13-keys); the handshake is then complete for the server. It has no
  timer (RFC 6347 §4.2.4: the side with the last flight only answers):
  a retransmission of the client's Finished (protected, so genuine; a
  replay is stopped by the replay window) gets flight 6 again, at most
  once per timer value, for `final_flight_linger` (240 s, "for at least
  twice the default MSL"). **The record layer refuses unprotected records
  from that moment**, not after that period as §3.7 expected: a
  retransmitted flight 5 is recognised by its protected Finished, and a
  new ClientHello goes to the acceptor (`Acceptor::route`), so nothing
  unprotected is needed. Application data of epoch 1 before the
  handshake completes is discarded (RFC 6347 §4.1).
- **After the handshake.** Renegotiation is refused (§2): a protected
  ClientHello (message_seq 0, RFC 6347 §4.2.2) or HelloRequest gets a
  no_renegotiation warning (RFC 5246 §7.2.2) and changes nothing; any
  other handshake message, a content type that was not negotiated
  (heartbeat, ACK) and a protected ChangeCipherSpec are
  unexpected_message. Warning alerts other than close_notify are ignored
  (§5.7), close_notify is answered with one (RFC 5246 §7.2.1), a fatal
  alert ends the connection. DTLS 1.2 has no key update (§5.8): when the
  sending key comes within `KEY_UPDATE_RESERVE` records of its limit,
  `send` closes the connection (a close_notify, sealed in the reserve) and
  returns `Error::Closed`.
- **Configuration and features.** `ServerConfigBuilder::with_versions`,
  `with_dtls12_cipher_suites`; `ServerConfig::versions`, `supports`,
  `dtls12_cipher_suites`; `DEFAULT_VERSIONS`,
  `DEFAULT_DTLS12_CIPHER_SUITES`. The feature `dtls12` (default) of
  `dtls13-handshake` and of the facade (as §3.13 planned) builds the
  DTLS 1.2 state machine; without it the server speaks DTLS 1.3 only
  and DTLS 1.2 in `with_versions` is a configuration error.
- **The routing of M8 to M10** (`Acceptor::route`, the connection's own
  ClientHello, its fragments compared byte for byte, disowned on a
  mismatch) is shared by both versions (`own_hello.rs`); a retransmitted
  ClientHello2 resends flight 4, rate-limited.
- **Fragmented ClientHellos and the pending pool** (§7.2, "As
  implemented (streaming)"). A DTLS 1.2 ClientHello in fragments waits
  in the pool like a DTLS 1.3 one. Buffered whole (`streaming` off, an
  address the pool remembers, a ClientHello2), it is answered as usual
  once whole. A streamed one keeps only what a HelloRetryRequest needs,
  not the fields the HelloVerifyRequest's cookie binds (RFC 6347
  §4.2.1), so a streamed hello that does not offer DTLS 1.3, or whose
  configuration does not speak it, is dropped as
  `DropReason::RetryBuffered` with its address remembered: the client's
  retransmission (RFC 6347 §4.2.4.1, 1 s) is buffered whole and gets the
  HelloVerifyRequest. A DTLS 1.2 hello rarely comes in fragments (one
  without hybrid shares is a few hundred bytes), so this costs a second
  only on unusual paths; the alternative, a second skeleton with the
  DTLS 1.2 cookie fields, was not worth its code.

**As implemented (M13): the DTLS 1.3 client.** The rules were checked
against the RFC texts (RFC 9147 §4.5.2, §5, §5.1, §5.2, §5.5, §5.7, §5.8,
§6.1, §7, §8; RFC 8446 §2, §4.1.2 to §4.1.4, §4.2, §4.2.1, §4.2.8,
§4.3.1, §4.3.2, §4.4.2 to §4.4.4, §4.6.1, §4.6.3, §5.1, §6; RFC 6066 §3;
RFC 7301 §3.1; RFC 8449 §4; fetched 2026-12-11). The DTLS 1.2 client
follows it (below).

- **API.** `ClientConnection::new(Arc<ClientConfig>, ServerName<'static>,
  now)` (rustls-pki-types' `ServerName`: a DNS name, sent as
  server_name without a trailing dot and lowercased, or an IP address,
  never sent, RFC 6066 §3) mirrors `ServerConnection`: `handle_datagram`,
  `poll_transmit`, `poll_timeout`, `handle_timeout`, `poll_event`,
  `send`, `close`, `key_update`, `export_keying_material`,
  `is_handshaking`, `is_closed`, `negotiated` (an `Option`: known once
  the server's CertificateVerify verified), `alpn`, `peer_certificates`
  (the server's chain, verified), `server_name`, `client_random`,
  `unprotected_alert`, `stats`, `mtu`/`set_mtu`, `memory_usage`,
  `version`. The same `Event`, `Error`, `Incoming`, `Negotiated` and
  `Stats` as the server (`Stats::hello_retry_requests` is new;
  `flight_restarts` counts, for the client, the epoch-0 messages taken
  besides one already taken at the same `message_seq`).
  `ClientConfig::builder()` (feature `aws-lc-rs`) or
  `builder_with_provider`; **main settings**: the server certificate
  verifier (required), `with_client_cert`, `with_alpn_protocols`,
  `with_mtu` (1200), `with_handshake_timeout` (30 s), `with_idle_timeout`
  (off); **advanced**, with derived defaults: suites
  (`DEFAULT_CIPHER_SUITES`), groups (`DEFAULT_GROUPS`), the groups of the
  first key shares (derived: the first group and, when it is a hybrid
  group, also the first classical one, as OpenSSL 4.1 does, so that a
  server without the hybrid group needs no HelloRetryRequest), limits,
  timer, record configuration, `with_record_size_limit` (not sent by
  default), the clock, `old_epoch_linger`, `key_update_answer_interval`.
  The facade's `client` feature (off by default, §3.13) exports
  `dtls13::client` with the verifiers and `ServerName`; the example
  `echo_client`.
- **The ClientHello** (RFC 8446 §4.1.2, RFC 9147 §5.3): legacy_version
  DTLS 1.2, a fresh random, empty legacy_session_id and legacy_cookie,
  null compression only, then server_name, supported_versions (DTLS 1.3),
  supported_groups, signature_algorithms (the verifier's schemes), ALPN,
  record_size_limit when configured, cookie (ClientHello2) and key_share.
  ClientHello2 repeats ClientHello1 but for the cookie and the shares
  (the requested group's alone when the HelloRetryRequest asked for one).
  A hybrid ClientHello (1.4 KB) goes out in fragments within the MTU
  (`Flight`, RFC 9147 §5.5), which the server's pool reassembles (§7).
  Until the ServerHello the record layer is one of the first configured
  suite, which only opens and seals epoch 0; the layer of the chosen
  suite takes over the epoch-0 numbering (`RecordLayer13::next_write_seq`,
  new in dtls13-record) when the server's keys are confirmed (below).
- **Unprotected input is provisional, never fatal.** Everything the
  server sends before its handshake keys are in use is unauthenticated:
  the HelloRetryRequest, the ServerHello, epoch-0 alerts and ACKs. The
  server side already ignores such input (M8, M11); the client follows
  the same rule, so that a blind attacker who knows the two addresses
  (a forged ServerHello needs no more than that) can neither end nor
  stall the handshake:
  - an epoch-0 alert is ignored and counted
    (`Stats::unprotected_ignored`); the last one is remembered
    (`unprotected_alert()`) and, if the handshake then gives up, it is
    the error (`Error::AlertReceived`), unless a provisional message was
    refused, whose error comes first; otherwise `HandshakeTimeout`. The
    cost: a server that refuses the ClientHello (no common parameters,
    say) is noticed at the handshake deadline, not at once, as on the
    server side (§3.12, "As implemented (M8)");
  - an epoch-0 ACK is never applied; while the ClientHello is out it is
    a (rate-limited) hint to resend it (the server's pool may ask for
    missing fragments, §7 "As implemented (streaming)");
  - **every HelloRetryRequest and ServerHello is a candidate.** The
    server's epoch-0 messages are reassembled apart (up to 32 at once
    and 64 KiB in all, by `message_seq`, type and length; a whole message is taken as it is,
    so a forged whole copy cannot spoil the pieces of a genuine one).
    Each distinct HelloRetryRequest (at message_seq 0) is kept with its
    ClientHello2 (at most 16), and each distinct ServerHello (at
    message_seq 0, answering ClientHello1, or at 1, answering a
    ClientHello2 **that went out** and it is consistent with: the suite
    and the requested group, RFC 8446 §4.1.4, §4.2.8) becomes a
    candidate (at most 16). Only the ClientHello2s sent count: the
    re-review of the pull request planted 16 forged HelloRetryRequests
    (never answered) and made each forged ServerHello at message_seq 1
    one candidate per HelloRetryRequest, each with an eviction, so that
    one to four forged datagrams flushed the table (284, 86, 14 of 300
    handshakes completed); now a ServerHello makes one candidate per
    ClientHello it can answer, one or two in practice. The table of
    HelloRetryRequests stays at 16: a genuine one not answered yet (a
    forged one came first) is answered when its copy comes while the
    flight is ClientHello1 again, and with four entries forged ones
    pushed it out first (34 of 10,000 simulated seeds stalled instead of
    2). Limiting a ServerHello to one eviction was tried too and did
    worse (its second candidate, the genuine one, was dropped). Its
    share is completed once (`KxPending::agree`, which keeps the key
    pair; one ML-KEM decapsulation per hybrid ServerHello), its key
    schedule run, and only a record layer with the server's handshake
    read keys kept (a few hundred bytes); the candidate that wins is
    derived again in full from its ServerHello and a copy of the
    HelloRetryRequest it answers. A candidate that
    breaks a rule is **refused**: no alert, the client waits for
    another copy (RFC 9147 §4.5.2 drops invalid input; a refusal is the
    error if the handshake gives up). A copy with the bytes of one taken
    is a retransmission (a rate-limited resend of our flight);
  - **the first protected record that deprotects picks the candidate.**
    Before then the record layer has no keys, so a record of epoch 2
    (by the low epoch bits of its unified header) is tried with each
    candidate's trial layer on a copy; the first whose keys open it is
    the server's (its sender knew our key
    share, so it saw our ClientHello: beyond a blind forger), and its
    state becomes the connection's. A record that no candidate opens is
    kept (16 records, 16 KiB at most; when full, one at random gives way,
    so junk records behind a genuine reordered one push it out only by
    chance) and tried again whenever a candidate is added, with the
    candidates added since it was last tried only (re-review: trying all
    kept records with all candidates cost 1.1 ms per forged ServerHello
    with full tables; now 0.13 ms, most of it the key agreement), so a flight whose records come
    before its ServerHello (reordering, or a ServerHello still in
    pieces) is not lost (review of the M13 pull request: it was dropped
    until the server's retransmission). The ClientHello flight is
    acknowledged then (RFC 9147 §7.2), not at the ServerHello: a forged
    ServerHello must not stop our retransmissions. From then on nothing
    unprotected is looked at but as a hint that the server retransmitted
    (rate-limited, RFC 9147 §5.8.1 case 3), and the reassembler refuses
    unprotected fragments; everything after it (EncryptedExtensions on)
    is protected and its faults are fatal with their alerts, protected;
  - **which ClientHello2 is sent.** One at a time: a server that sees two
    ClientHello2s of one random may take the second for a new
    association (ours does: `Acceptor::route` sends it to the connection,
    which disowns its hello, §7 "As implemented (M10)"), so sending each
    candidate's would rebuild the server's connection again and again
    under loss (tried, and the simulator showed it). The first
    HelloRetryRequest after ClientHello1 went out is answered; later ones
    stay candidates for a ServerHello. When an epoch-0 alert comes while
    a ClientHello2 is out, the server may have refused it (an invalid or
    expired cookie gets illegal_parameter, RFC 9147 §5.1, which "allows
    the client to restart the connection from scratch without a cookie",
    or the HelloRetryRequest it answers was forged and the genuine one
    lost): the flight goes back to ClientHello1 (rate-limited like any
    resend the peer causes), and the next HelloRetryRequest, a known one
    again or a new one, is answered. This also recovers a cookie that
    expired during a long run of losses, which the application had to do
    before (the server-side simulator restarts its client for it). A
    fallback to ClientHello1 after a few unanswered ClientHello2
    retransmissions, without an alert, was tried and made things worse
    (the same churn with our server); it is not done.
  - **Eviction is not steerable by what the peer can count up.** The
    first version evicted the candidate that did not answer the flight,
    then the least seen, then the oldest, and the reassembly with the
    fewest bytes: the review showed that a blind forger steered all of
    it (copies sent three times raised their sightings; after an
    answered forged HelloRetryRequest the genuine ServerHello to
    ClientHello1 went first; eight large forged pieces pushed out a
    genuine ServerHello in pieces), and probes stalled the handshake in
    WaitServerHello. Now, in a full table, one entry older than a
    quarter of the retransmission timer (250 ms at first) gives way, at
    random; when all are younger, among candidates and
    HelloRetryRequests (never the one answered, and first those whose
    ClientHello2 never went out) one at random as well, so forgeries
    that race ahead of the genuine ServerHello cannot keep it out and a
    burst behind it removes it only by chance (one in sixteen per
    forgery). Among reassemblies the newcomer is always taken and the
    one **least recently added to** gives way. The first fix refused the
    newcomer while every entry was fresh; the re-review showed that a
    slow blind trickle of pieces, each claiming a new length, kept all
    eight entries fresh, so the genuine ServerHello's first piece was
    refused on every retransmission (33 pieces a second: 113 of 200
    taken; 100 a second, about 12 KB/s: none). The pieces of a genuine
    message come within one flight, and a datagram may start two new
    copies at most (the final re-review packed 32 one-byte pieces of new
    lengths into one record, which pushed out the genuine copy in
    progress), so a forger now has to send 16 datagrams between two of
    them (16 / g datagrams a second for a gap g between them, 1,600 a
    second for 10 ms), and a retransmission adds to the same copy
    again. *Bound*: no policy keeps a fragmented
    unprotected message safe from a blind forger fast enough to
    replace the whole table between two of its pieces; this one makes
    that rate the table size over the gap, rather than a trickle.
  - A handshake that ends before it completed reports no `negotiated`
    and no `alpn` (they are set as the server's messages come). A
    CertificateEntry extension of the server is unsupported_extension:
    the client offers none (RFC 8446 §4.4.2, §4.2).
  - *Residual risk*, as for every unprotected flight (§3.8 "As
    implemented (M6)", §7 "As implemented (M10)"): a forged piece of the
    exact length of a genuine fragmented ServerHello that fills a missing
    range spoils that copy (a candidate that never confirms); only a copy
    without forged pieces completes. A forged HelloRetryRequest that
    wins the race against the genuine one, when every genuine reply to
    ClientHello1 is lost and the server's refusal of the forged cookie
    never arrives, stalls the handshake until its deadline. A forger who
    sends forgeries without pause can keep the tables full: each forged
    ServerHello behind the genuine one removes it with probability 1/16, so
    a burst long enough between the ServerHello and its next records
    removes it, and then only a retransmission of the server brings it
    back (its records are kept and confirm it at once). The simulator
    measures it, 10,000 seeds, half of them with forgeries: with the
    random forger (40 % of datagrams trigger one to three forgeries,
    a third of them ServerHellos and HelloRetryRequests towards the
    client) 1 of about 2,500 seeds fails (hybrid, 50 % loss); with the
    adaptive forger (it sees when the server's datagrams with a
    ServerHello go, not what they hold, and sends one to six forged
    ServerHellos and HelloRetryRequests timed from just before each to
    12 ms after it, on top of the random ones) 15 of about 2,500 fail,
    all with hybrid hellos at an MTU of 300 (the ServerHello in about
    five datagrams, each followed by a burst) and 10 % loss or more;
    without forgeries none fails. Before the review's changes the
    adaptive forger stalled about 40 % of its seeds. After the
    re-review's changes, with half of the forging seeds also sending the
    trickle (five ServerHello pieces of new lengths 10 ms apart behind
    every datagram, about 100 a second): 5 of 10,000 seeds fail, all
    hybrid, all but one adaptive at an MTU of 300; without the trickle
    2. The code of the first fix stalled about 770 of 10,000 with the
    trickle. This client ignores
    unprotected alerts, so forged alerts change nothing; what such a
    forger achieves is a delay up to the handshake deadline, never a
    failed handshake with an alert. An on-path attacker that can read
    the ClientHello knows our key share and can make a ServerHello and
    records that pick its candidate; the handshake then fails at the
    server's CertificateVerify (it cannot sign with the server's key):
    as with any TLS, an attacker on the path can always disrupt.
- **The rest of the handshake** (RFC 8446 §4.3, §4.4): EncryptedExtensions
  may carry only server_name (empty), ALPN (exactly one name the client
  offered, RFC 7301 §3.1), record_size_limit (then the server's limit
  bounds what we send and ours, which the server now knows, what we
  accept, RFC 8449 §4; without it the client sends DTLSInnerPlaintext of
  at most 2^14, as the server does towards OpenSSL, §4.2) and
  supported_groups; an extension the client did not offer is
  unsupported_extension, one of another message illegal_parameter (RFC
  8446 §4.2). A CertificateRequest needs an empty context and
  signature_algorithms (missing_extension). The server's Certificate
  needs an empty context; an empty one is decode_error (RFC 8446
  §4.4.2.4); the chain goes to `verify_server_cert` with the
  connection's name and the configuration's clock, the CertificateVerify
  to `verify_signature` (the content of `tls13_signed_content(Server,
  ..)`), the Finished is compared in constant time. Messages must come
  in epoch 2, in order (unexpected_message otherwise); a Finished or
  KeyUpdate must end its record (RFC 8446 §5.1).
- **The final flight and the handshake's end.** After the server's
  Finished: Certificate (the configured key when the CertificateRequest
  lists its scheme, else an empty one, RFC 8446 §4.4.2), CertificateVerify
  (with a key) and Finished, in epoch 2, then `Event::HandshakeComplete`:
  the epoch-3 keys are installed for both directions at once, so
  application data can go immediately (RFC 8446 §4.4.4; the final
  flight stays in epoch 2, RFC 9147 §4.2.1, and the record layer's two
  write epochs hold both). Data that reaches the server before the
  Finished is dropped by it (RFC 9147 §5.8.1), so the application sends
  what `poll_transmit` has first (documented on `send`). The final
  flight is retransmitted until acknowledged: by an ACK of any of its
  transmissions, or implicitly by a post-handshake message of the server
  (a NewSessionTicket or a KeyUpdate in epoch 3, which a server sends
  only once it has the client's Finished, RFC 8446 §4.6.1); a server
  retransmitting its epoch-2 flight gets it again (rate-limited). The
  drop pattern of OpenSSL issue 34329 (the ServerHello datagram lost, the
  flight completed from the retransmission, no ticket after the ACK) is
  tested here too: in OpenSSL's client it ends in a blocking read for
  application data once the ACK completes the handshake (§9.5, issue 2);
  this client is sans-IO and never blocks, nothing but that ACK, or a
  ticket, is waited for, and data flows from `HandshakeComplete` on (tests:
  `lost_server_hello_datagram`, `lost_final_ack`, and OpenSSL's
  `s_server -num_tickets 0` with the ServerHello datagram lost). Past the
  retransmission limit without an acknowledgement the connection fails
  (`HandshakeTimeout`). Then unprotected records are refused, and the
  server's handshake keys are retired after `old_epoch_linger`.
- **KeyUpdate** as on the server side (§3.12, "As implemented (M8)"),
  mirrored, with one more rule: the client's own KeyUpdate waits until
  the final flight is acknowledged (`Error::KeyUpdateInProgress`; RFC
  9147 §8 and erratum 8047 move to new keys only once every earlier
  message is acknowledged, and the record layer keeps two write
  epochs). A KeyUpdate of the server is acknowledged at once and its
  keys taken whatever the client's own update is doing, so a lost ACK of
  it costs one retransmission and never stops the client's data (OpenSSL
  issue 34328's case; test `lost_ack_of_the_servers_key_update` and the
  OpenSSL case "lost key update ack").
- **Not done (later)**: resumption and 0-RTT (§2),
  post-handshake authentication (§2), connection IDs. Recorded vectors
  of the client against OpenSSL (as `recorded.rs` does for the server)
  are not made: the client's side would need a deterministic provider
  for its key shares and random, and its candidates make every datagram
  of OpenSSL's depend on them; the interop cases run live in CI instead.

**As implemented (M13): the DTLS 1.2 client.** The rules were checked
against the RFC texts (RFC 6347 §4.1, §4.2.1, §4.2.2, §4.2.4, §4.2.6;
RFC 5246 §7.2, §7.3, §7.4.1.1, §7.4.1.3, §7.4.1.4, §7.4.2, §7.4.4 to
§7.4.9; RFC 7627 §3, §5.1, §5.3; RFC 5746 §3.4, §3.6; RFC 8422 §5.1,
§5.2, §5.4, §5.5, §5.7, §5.10; RFC 8446 §4.1.3, §4.2.1; fetched
2026-12-11). With the `dtls12` feature (on by default) the client offers
both versions; `with_versions` and `with_dtls12_cipher_suites`
(advanced: `DEFAULT_VERSIONS`, `DEFAULT_DTLS12_CIPHER_SUITES`, the
ECDHE_ECDSA AEAD suites, §2) choose. `ClientConnection::version()` says
DTLS 1.3 until a DTLS 1.2 server's first flight is taken; `key_update` is
`Error::Unsupported` on a DTLS 1.2 connection.

- **One ClientHello for both** (RFC 8446 §4.2.1, RFC 6347 §4.2.1):
  supported_versions lists DTLS 1.3 and 1.2, the cipher suites of both
  and TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746 §3.6: the client never
  renegotiates), ec_point_formats (uncompressed, RFC 8422 §5.1.2) and
  extended_master_secret are added. A client with DTLS 1.2 only sends no
  supported_versions and no key_share, and no hybrid group (TLS 1.3
  only, §7.4). RFC 8422 §5.1: a server's ECDSA certificate must be on a
  curve among the client's groups, so a DTLS 1.2 server with a P-256
  certificate refuses a client whose groups are X25519 alone (ours and
  OpenSSL do; the defaults have P-256 and P-384).
- **The hello phase of `Client13` takes the DTLS 1.2 answers**, so the
  rules for unprotected input above hold for them too (and a ServerHello
  of either version is a candidate):
  - a **HelloVerifyRequest** (server_version DTLS 1.0 or 1.2) makes
    ClientHello2 with its cookie, message_seq 1 (RFC 6347 §4.2.1,
    §4.2.2). The first is taken at once. Another cookie is taken only
    after the current ClientHello2 went out twice more on the timer
    unanswered (three times with a client certificate, below): the
    ServerHello does not say which ClientHello2 it answers, yet the
    transcript holds it (§4.2.6), and a server that took the first and
    lost its flight would see a client switched to a forged cookie fail
    its Finished. A server that refuses a cookie answers each
    ClientHello2 with a new HelloVerifyRequest, so its own comes again
    after the retransmissions. The cookies of our server change with
    time, so "the same cookie twice" cannot tell the genuine one (tried).
    A HelloVerifyRequest is refused after a HelloRetryRequest was
    answered (a DTLS 1.3 server), unless that ClientHello2 went out
    twice more unanswered: a forged HelloRetryRequest answered before the
    server's HelloVerifyRequest stalled the handshake otherwise (the
    simulator's find). A ServerHello does not restart the count (it may
    be forged: one forged ServerHello per retransmission kept the
    server's HelloVerifyRequest out, the final re-review);
  - a **DTLS 1.2 ServerHello** (no supported_versions): legacy_version
    DTLS 1.2, a DTLS 1.2 suite offered, null compression. **The downgrade
    sentinel** (RFC 8446 §4.1.3: a TLS 1.3 client "MUST check that the
    last 8 bytes are not equal" to `DOWNGRD\x01` and abort with
    illegal_parameter) is checked when the client offered DTLS 1.3 too;
    the ServerHello is unprotected, so it is refused (the error at the
    deadline) rather than fatal, and a client with DTLS 1.2 only takes
    it (our server, and OpenSSL, set it for such a client). The
    extensions: those the client offered (unsupported_extension
    otherwise), extended_master_secret **required** (RFC 7627 §5.3:
    handshake_failure), renegotiation_info empty (RFC 5746 §3.4),
    ec_point_formats with uncompressed, ALPN one offered name, and
    supported_groups ignored (not defined there, but webrtc-rs `dtls`
    sends it);
  - **the rest of flight 4** (Certificate, ServerKeyExchange,
    CertificateRequest, ServerHelloDone) is reassembled like the
    ServerHellos, one copy per message_seq, type and length, in a table
    of its own (32 copies, 64 KiB; so that a trickle of forged
    ServerHello pieces cannot push out a Certificate that needs several
    retransmissions under loss: 22 of 10,000 simulated seeds stalled
    with a shared table), into whole messages (at most 16 and 64 KiB;
    all counted in `memory_usage`, which did not count them before the
    review). A message is taken only at a message_seq its type can have
    after a ServerHello at 0 or 1: nine **slots** (message_seq and type).
    When the ServerHellos (16) or the messages are full, the newest of
    each slot stays (a newcomer is the newest of its own; a ServerHello's
    slot is its message_seq); of the others
    one that did not come again gives way if there is one, one past the
    acknowledgement delay at random, else any at random (when only the
    newest are left, the bytes being full, any of them). Each new
    ServerHello or message tries the flights it completes, newest first
    but the ServerHellos that came again before the others, and each
    retransmission of the server (a copy of a message taken) the
    flights not tried yet, oldest first, at most once per
    acknowledgement delay, first those all of whose messages came again
    (the server resends its whole flight; a forger's copies come again
    only if it replays them), then the others; in between, a copy that
    marks a ServerHello or message as sent again for the first time
    tries the flights all of whose messages came again; 8 signature checks
    per call (cheap refusals, a message that does not decode, do not
    count; 64 flights looked at at most), a flight refused is never
    checked again (1024 remembered). The final re-review starved the
    server's flight with forged ServerHello, ServerKeyExchange and
    Certificate triples sent with every datagram of the server's: the
    oldest-first sweep ranked the server's flight about 40th, at 8 checks
    per retransmission (3 of 40 probe cases failed); all 40 complete
    now, with up to 40 triples per datagram. The review had 15 forged
    ServerHellos and a forged Certificate next to the genuine ServerHello
    take every check of the newest-first pass, with retransmissions
    ignored as known copies: the handshake failed at its deadline. Now
    a forger who does not replay its own forgeries delays the server's
    flight by one retransmission at most; one who does, by one
    retransmission per 8 replayed forged flights (each refused once and
    never again), and a forged message costs at most 8 signature checks (about 40 µs a forged ServerKeyExchange measured).
    The same probe still failed about 1 run in 20 (once in CI), with 12
    or 24 triples per datagram. With the client's randomness fixed by
    seed (the tests' `DeterministicProvider::seeded`), a failing run
    replays exactly, and its trace showed three causes. The messages
    gave way at random from one pool: the server's Certificate or
    ServerHelloDone to its own later messages behind 24 forged ones (16
    kept), its ServerHello to forged ServerHellos. The sweep of a
    retransmission ran at the server's ServerHello, the first of its
    copies, and the copies behind it, within the acknowledgement delay,
    swept nothing: the flight waited for the next retransmission. And
    the newest-first pass of a new message spent its checks (8, and 64
    flights looked at) on forged ServerHellos taken after the server's.
    Hence the three rules above. The newest of each slot stays:
    forgeries that come before a message of the server's, copies of it
    or of other messages, cannot push it out (those behind it push it
    out at random, as before; then the server's next copy is the newest
    again); the nine slots are fewer than the 16 messages, so a full
    table always has an older one to give way. The ServerHellos and
    messages that came again stay before the others, and those
    ServerHellos are tried first by a new message: the server's, once
    its retransmission came, is not behind forged ones taken after it.
    The first mark of a copy sweeps the flights all of whose messages
    came again: each entry is marked once, so it costs at most 8 more
    signature checks per message, as a new message does. The limits are
    those before: 16 ServerHellos, 16 messages and 64 KiB, 8 signature
    checks and 64 flights looked at per call, a full sweep once per
    acknowledgement delay. The newest-of-slot rule alone made the probe
    pass (300 seeds, 12,000 runs); without the other two the tests
    `the_server_s_flight_is_checked_once_all_of_it_came_again` and
    `a_new_message_tries_the_server_hello_that_came_again_first` wait
    one retransmission more (they fail). Before: 24 of 12,000 runs of
    the probe failed, and
    `forged_flights_ahead_of_the_server_s_do_not_starve_it_seeded`
    replays 8 seeds that failed every time; after: none of 3,000 seeds
    of the probe (120,000 runs), of 10,000 seeds each of four of its
    cases (12, 24 and 40 triples between the server's ServerHello and
    the rest, 12 before the whole flight) and of 1,000 runs of the test
    with the real randomness. The
    DTLS 1.3 client has no such sweep (each protected record is tried
    with the keys of every candidate, and the kept records with each new
    one, without a cap), and the DTLS 1.2 server takes the client's
    flight 5 provisionally, one message at a time (§3.12 "As implemented
    (M11)"): neither keeps candidates to combine, so neither changed. The
    flights are: a ServerHello at message_seq n, a
    Certificate at n+1, a ServerKeyExchange at n+2, a
    CertificateRequest perhaps, a ServerHelloDone. The ServerKeyExchange
    must use a classical group the client offered, and its signature
    (`verify_signature` with DTLS 1.2, over both randoms and the
    parameters, RFC 8422 §5.4) under the Certificate's key picks the
    server's flight: a blind forger knows neither random. That flight
    then has its chain verified for the name: past the signature it is
    not a blind forgery, so a refusal (a wrong name, say) is fatal with
    its alert, at once rather than at the deadline. A CertificateRequest
    without `ecdsa_sign(64)` gets an empty Certificate (RFC 8422 §5.5).
    The first version took the newest ServerHello and one reassembly of
    the rest; the simulator showed that forged ServerHellos in the gap
    and forged pieces of another length stalled it;
  - the taken flight becomes a `Handoff12` and `ClientConnection`
    swaps in `Client12` (`client12.rs`), which sends **flight 5**
    (Certificate when asked, ClientKeyExchange, CertificateVerify signing
    the handshake messages with a key, ChangeCipherSpec, Finished in
    epoch 1; RFC 7627 §3: the master secret from the session hash
    through the ClientKeyExchange; `MasterSecret12::extended`) and waits
    for the server's Finished in epoch 1 (its ChangeCipherSpec is
    unprotected and ignored), retransmitting the whole flight on the
    timer or when the server's flight 4 comes again (rate-limited, RFC
    6347 §4.2.4). `negotiated` and `alpn` are known once the server's
    Finished verified (the ServerHello's choices are authenticated only
    by it). Then application data, close_notify, the exporter (RFC
    5705), a HelloRequest answered with a no_renegotiation warning, and
    near the AEAD limit a close (no KeyUpdate in DTLS 1.2, §5.8).
    Application data that comes before the server's Finished is dropped
    (not taken unauthenticated by the Finished; a server that sends data
    right after a lost Finished loses it, as with any DTLS 1.2 stack).
- **Other transcripts.** When the client switched cookies, the earlier
  ClientHello2s (up to 3) stay possible answers of the ServerHello. Each
  gives another session hash, master secret and keys (RFC 7627), so
  flight 5 carries a Finished for each, sealed under its own keys and
  sealed again at every transmission (a server that took one opens it;
  the others fail to deprotect and are dropped, RFC 6347 §4.1.2.7). The
  server's Finished then opens under the keys of its transcript, which
  becomes the connection's (`Stats::transcript_switches`), and flight 5
  is made again with its Finished (the review: a retransmission after
  the switch sealed the other transcript's verify_data). Not with a
  client certificate: the CertificateVerify is unprotected and signs one
  transcript, so the client waits longer before it switches cookies.
- *Residual risk* (the simulator, 10,000 seeds, a third of them DTLS 1.2
  servers, half of those with forgeries: forged HelloVerifyRequests,
  DTLS 1.2 ServerHellos and pieces of the rest of flight 4, random or
  timed behind the server's ServerHello datagrams, and half of the
  forging ones the trickle of ServerHello pieces): after the reviews'
  changes none of about 3,300 DTLS 1.2 seeds fails (before them 5, all
  with forgeries and 50 % loss). What could remain is a forged
  HelloVerifyRequest under heavy loss:
  the client switches to the forged cookie after its retransmissions
  went unanswered, the server refuses it with a new HelloVerifyRequest,
  the client takes that one too, and our server, which had taken an
  earlier ClientHello2 of this random, starts a new association for the
  new cookie (§7 "As implemented (M10)") whose flight the client, past
  its handoff, no longer takes. Without forgeries none fails. A DTLS 1.2
  server answers a hello in fragments (the hybrid share of the default
  client) only from a retransmission that arrives whole
  (`DropReason::RetryBuffered`): at an MTU of 300 and 30 % loss that
  rarely happens, so the simulator caps the loss of those cases at 10 %
  (the default MTU of 1200 needs two fragments). OpenSSL's `s_server
  -listen` takes a ClientHello in one datagram only: a client for such
  a server sets `with_key_shares(&[X25519])` (the hybrid share then
  comes after a HelloRetryRequest from a DTLS 1.3 server) or DTLS 1.2
  alone.
- **Interoperability**: OpenSSL 4.1.1 `s_server -dtls1_2` (with
  `-listen` for its HelloVerifyRequest, each suite, P-256, P-384 and
  Ed25519 keys, ALPN, a client certificate, MTU 300, lost datagrams, the
  name check) and `-dtls` (both versions: the client with both gets DTLS
  1.3, the client with DTLS 1.2 only gets DTLS 1.2 and the sentinel);
  dimpl 0.9 `Dtls::new_12` and `new_auto`; webrtc-rs `dtls` 0.17 as the
  server (P-256 and Ed25519 keys, client certificates, lost datagrams,
  the exporter). OpenSSL signs with ECDSA-SHA256 under its P-384 key in
  DTLS 1.2 (TLS 1.2 does not tie the hash to the curve). webrtc-rs sends
  supported_groups in its ServerHello (found here, tolerated).

### 3.13 `dtls13` (facade)

Re-exports the pieces so a user can depend on `dtls13` alone. Users who only
need one part (for example the codec in a sniffer or a proxy) depend on that
crate directly.

| Feature | Default | Turns on |
|---|---|---|
| `server` | yes | `dtls13::server` (Acceptor, ServerConfig, ServerConnection) |
| `client` | no | `dtls13::client` (M13: the DTLS 1.3 client, and with `dtls12` the DTLS 1.2 client) |
| `dtls12` | yes | DTLS 1.2 support in the state machines |
| `mlkem` | yes | the hybrid groups (X25519MLKEM768 first) |
| `aws-lc-rs` | yes | the default crypto provider |
| `webpki` | yes | `WebPkiClientVerifier` (and the server verifier for the client) |
| `std` | yes | reserved: `no_std` is not a goal now (Q7) |

Modules: `dtls13::codec`, `dtls13::crypto`, `dtls13::keys`, `dtls13::cert`,
`dtls13::server`, `dtls13::client`, and the common types (`Event`, `Error`,
`Config` types) at the root.

**As implemented (M9).** Differences from the plan, and why; the
interop results are in §9.5.

- **Features: `server`, `aws-lc-rs`, `webpki`**, all default. A feature
  comes with what it turns on, so that none is a no-op: `client` with the
  client (M13), `dtls12` with the DTLS 1.2 state machines (M11: done,
  default, as planned), `mlkem` with the hybrid groups in the default
  configuration (M10; the group can already be configured by hand). `std` is left out rather than reserved:
  no_std is not a goal (Q7), and a feature that does nothing would be
  part of the API all the same.
- **Modules.** `dtls13::server` is `dtls13-handshake` (all of it) plus the
  cookie and certificate types a server needs (`CookieKeys`,
  `CookieConfig`, `CookieSecret`, `ClientAddress`, `CertifiedKey`,
  `ClientCertVerifier`, `ResolvesServerCert`); `Error`, `Event` and
  `ServerConfig` are also at the root. The protocol crates stay
  re-exported as `codec`, `crypto`, `keys`, `record`, `fragment`,
  `cookie`, `cert` (the plan named only some). The re-export
  `dtls13::handshake` of M8 became `dtls13::server`.
- **`Acceptor::route` and `Route`** (new, in `dtls13-handshake`): the
  routing rules of §3.12 "As implemented (M8)" in one cheap call, from
  the datagram and the connection the address has: `Connection` (not a
  ClientHello, or one with the connection's own random), `Accept` (no
  connection) or `AcceptRequiringCookie` (a new association, RFC 9147
  §5.11, whose connection may replace the old one). The facade's
  documentation, the echo example and the tests' routers use it, so the
  rule that was easy to get wrong (a retransmitted ClientHello2 sent to
  the acceptor makes a second connection) lives in one place.
- **The documentation** of the facade is the landing page: the sans-I/O
  shape, a complete echo server on a blocking socket (compiled as a
  doctest, not run: it binds a socket and reads key files), the routing
  rules with their reasons, and the features.
- **`CookiePolicy::WhenNeeded` changed** (found with OpenSSL 4.1, §9.5,
  and tightened after the review of the M9 pull request): a ClientHello
  without a cookie gets a connection only when **two** transmissions of
  the server's whole first flight fit in three times the datagram;
  otherwise the cookie exchange. Before, the connection sent what the
  budget of §5.2 allowed and waited for more bytes from the client. A
  client need not acknowledge a partial flight (RFC 9147 §7.3: "the use
  of the ACK message is optional, because the peer will retransmit in
  any case"), and OpenSSL 4.1.1's client sends nothing at all once it has
  a ServerHello (no partial ACK, no retransmitted ClientHello), so
  nothing but the server's own timer ever moves such a handshake, and
  nothing the client sends extends the budget. The first fix asked for
  one transmission only; the review showed that a single lost datagram
  then stalls the handshake just the same (a 482-byte hello, the
  ServerHello datagram lost: the resend got the 198 bytes left of the
  budget, then nothing until the 30 s deadline). Two transmissions cover
  one loss; a second loss of the flight can still stall such a
  connection until the handshake deadline, which is the price of
  skipping the cookie on a network declared free of amplification
  concerns. The bound (`first_flight_bound` in `server.rs`) is computed
  before the key exchange and the signature, from the configuration
  alone: the ServerHello with the group's share length, the
  EncryptedExtensions and CertificateRequest bodies, the certificate
  chain, a CertificateVerify of the longest signature (104 bytes, DER
  ECDSA P-384), the Finished, and 40 bytes for every fragment, the
  fragments cut by the MTU and by the client's record_size_limit (RFC
  8449; with a limit of 64 the flight is many small records, which the
  first fix did not count, so it overran three times the hello even
  without loss). So a hello that gets a HelloRetryRequest costs no
  ECDHE and no signature, as under `CookiePolicy::Always`. With
  OpenSSL's default hello (1480 bytes, with its X25519MLKEM768 share) the
  flight fits twice and there is no HelloRetryRequest; an X25519-only
  hello (240 bytes) and the review's 482-byte hello get one. Unit tests:
  across hello sizes and key types a hello taken without a cookie leaves
  room for the flight twice, and one that holds it once but not twice
  gets a HelloRetryRequest; with record_size_limit 64, 128 and 512 the
  same holds. Interop cases `no_cookie`, `no_cookie_small_hello`,
  `no_cookie_once_not_twice`.
- **An empty NewSessionTicket after the handshake** (on by default,
  `ServerConfigBuilder::with_empty_session_ticket`). When the server's
  datagram with the ServerHello is lost while a later datagram of the
  flight (with the Finished) arrives, an OpenSSL 4.1.1 client on a
  blocking socket without `SSL_MODE_AUTO_RETRY` (s_client, for one)
  completes the handshake on the server's ACK inside `SSL_read()`, which
  then blocks waiting for application data instead of returning, unless
  a NewSessionTicket follows the ACK: OpenSSL returns to its caller after
  a post-handshake message (§9.5, issue 2; openssl/openssl#34329). So the
  server sends one NewSessionTicket with
  `ticket_lifetime` 0 (RFC 8446 §4.6.1: "a value of zero indicates that
  the ticket should be discarded immediately") and an 8-byte random
  ticket, no extensions: no resumption is offered (§2). It is a
  post-handshake flight of its own (RFC 9147 §5.8.4), in the slot of the
  server's KeyUpdate: sent with the final ACK, resent on the
  retransmission timer, dropped without failing the connection after the
  retransmission limit; `key_update` is refused with
  `Error::KeyUpdateInProgress` (and an owed answer to update_requested
  waits) until it is acknowledged, because RFC 9147 §8 and erratum 8047
  move to new keys only once every earlier message is acknowledged. The
  cost: one record (about 55 bytes) and its ACK per handshake, and a
  KeyUpdate delayed by about one round trip. Checked with the interop
  harness: with the drop pattern of issue 2 every handshake completes
  with the ticket (cases `lost_server_hello` and
  `no_cookie_once_not_twice`, 5 of 5 runs of several key types) and
  stalls without it (`DTLS13_TICKET=0`); the full matrix passes with
  it, and a lost ACK of the ticket is recovered. Unit tests in
  `key_update.rs`. It does not help issue 1 of §9.5.
- **Idle timeout** (review of the M9 pull request:
  `handshake_timeout` was the only timeout).
  `ServerConfigBuilder::with_idle_timeout(Option<Duration>)` ends an
  established connection when no authentic (protected) record has come
  from the client for that long (`Error::IdleTimeout`, with a
  close_notify; the deadline is part of `poll_timeout`). What the server
  sends does not count, nor does anything unprotected. **Off by
  default**: the application owns its session table and its eviction
  (§4.1), DTLS has no keep-alive, and a useful value depends on the
  application's traffic; the echo example uses 300 s.
- **Send errors in the example and the documentation** (review): a
  failing `send_to` concerns one peer (a ClientHello from source port 0
  or a broadcast address gets EINVAL or EACCES), so it is logged and that
  peer's connection dropped; only `bind` and `recv_from` errors end the
  loop, and `recv_from`'s ConnectionRefused and ConnectionReset (an ICMP
  error of an earlier send; WSAECONNRESET on Windows) are ignored. The
  example also caps its table (`--max-connections`, 1000) and removes
  closed, failed and idle connections.
- **Feature combinations** (review): the example needs `webpki` too, the
  facade's doctest compiles without features, and the intra-doc links of
  the facade, `dtls13-cert` and `dtls13-handshake` resolve with any
  combination of features. The CI job `features`
  (`.github/scripts/features.sh`, not required yet) checks every crate
  without its default features and with each feature alone, the facade
  with all eight combinations (clippy with all targets, doctests, docs),
  and the docs of the workspace without default features.

**As implemented (M14): one crate.** The owner decided on 2026-12-13 to
publish one crate (§11), so the eight library crates became modules of
`dtls13` (`git mv`, so the history of each file follows):

- **Paths stay.** `dtls13::codec`, `crypto`, `keys`, `record`,
  `fragment`, `cookie` and `cert` are the modules the re-exports used to
  name, with the same items (`dtls13::cert::pki_types` included);
  `dtls13::server` is still all of the handshake (`pub use
  crate::handshake::*`) plus the cookie and certificate types, and
  `dtls13::client` the same selection as before (with `client::danger`);
  `Error`, `Event` and `ServerConfig` are at the root as before. What was
  `dtls13_codec::X` for a user of a part alone is now `dtls13::codec::X`.
- **Features.** The six of the facade keep their meaning. The features of
  the former crates become features of `dtls13` with the same names and
  effect: `conformance` (was `dtls13-crypto`'s, the provider conformance
  suite `dtls13::crypto::conformance`), `dangerous-keylog` and
  `tls13-prefix` (were `dtls13-keys`'s). `aws-lc-rs` and `webpki` turn on
  the optional dependencies directly. The protocol modules are always
  built; the handshake module only with `server` or `client` (with
  `client` alone, the server's part of it is built but not reachable).
- **Tests.** `tests/<module>/<name>.rs` is the integration test
  `<module>_<name>` (for example `handshake_openssl`), with its helpers in
  `tests/<module>/common/` and its vectors in `tests/<module>/vectors/`
  (the certificate fixtures in `tests/cert/fixtures/`); the crypto
  conformance vectors moved to `crates/dtls13/vectors/crypto/`. Each test
  names the features its former crate's dev-dependencies turned on
  (`aws-lc-rs`; `dangerous-keylog` and `tls13-prefix` for the record
  tests; `server`, `client`, `aws-lc-rs` and `webpki` for the handshake
  tests), and the few unit-test modules that use the aws-lc-rs provider
  or secret injection are gated on those features. With all features the
  same 965 tests pass as before (69 ignored, the interop cases), now in
  one crate.
- **Within one crate** `#[non_exhaustive]` no longer applies between the
  parts, so two `match` arms that only covered future variants of
  `fragment::Push` were removed (they were unreachable; the compiler now
  checks the match is complete). The submodule `keys::keys` became
  `keys::traffic_keys` (clippy's `module_inception`). No `pub` item
  changed visibility: every part was designed to be used alone and its
  public items are its documented API.
- **CI.** The `features` job checks the library without default features
  and with each of its nine features alone, all sixty-four combinations of
  the six main features (clippy with all targets, doctests, docs), and
  the tests without `mlkem` and without `dtls12`. The changelogs of the
  crates are merged into `crates/dtls13/CHANGELOG.md`.

**As implemented (M14): the public API of 0.1.0.** One crate left every
item `pub` that a sibling crate used to need. Before the first release the
API was cut to what a user of a sans-I/O DTLS library needs; 0.x may still
change it, but every public item is now one we mean to keep:

| Path | Public | Why |
|---|---|---|
| `dtls13::server`, `dtls13::client`, `Error`, `Event`, `ServerConfig` at the root | all of it | the configurations, connections, events, errors and the acceptor are the product |
| `dtls13::crypto` | the provider traits, the aws-lc-rs provider, the secret types, the input checks of §6 for providers, `conformance` (feature) | a third party must be able to write a provider and check it |
| `dtls13::cert` | `CertifiedKey`, the resolvers and `choose_key`, the client and server certificate verifiers (webpki and `danger`), `verify_signature` (for custom verifiers), the errors, `pki_types` | certificates are configuration, and verifiers are extension points |
| `dtls13::cookie` | `CookieKeys`, `CookieSecret`, `CookieConfig`, `ClientAddress`, `UnixTime`, `CookieError` and the config bounds | the acceptor's keys are configured (rotation, shared seed) |
| `dtls13::codec` | the code points, `DtlsVersion`, `Limits`, `DistinguishedName`, `DecodeErrorKind` | they appear in the signatures above (`Negotiated`, `Limits`, `ClientHelloInfo`, `record::Discard`) |
| `dtls13::record` | `RecordConfig`, `RecordError`, `Discard`, `Misuse` | `with_record_config` and `Error::Record` |
| `dtls13::fragment` | `TimerConfig`, `ReassemblyLimits` | `with_timer` and `Limits::reassembly` |

Everything else is internal (`pub(crate)`): the record layers, the replay
window and the sequence number reconstruction; fragmentation, flights, the
reassembler, the retransmission timer and the ACK tracker; the key
schedule (`keys` is a private module); the encoding and decoding of
records, handshake messages and extensions; cookie minting and checking
(`mint_dtls13`, `HrrState`, `ClientHelloParams`, ...); the signature
contents and scheme rules (`tls13_signed_content`, `select_scheme`,
`usable_for_handshake`, the context strings), the X.509 field reader
(`CertInfo`, `KeyType`), `CertifiedKey::suitability` and the
`disposition` methods of the error types. `dtls13::server` re-exports
the server's part of the handshake only: the client's types are in
`dtls13::client`, and the client's code is built only with the `client`
feature.

- **`unstable-internals`.** The integration tests test the layers under
  the handshake directly, or build the messages a peer would send, and
  the fuzz targets fuzz the codec, the record layer, fragmentation and
  cookies. Rewriting them against the public API would lose most of what
  they check, so the feature `unstable-internals` makes the internals
  reachable again: the private items are re-exported `pub` with
  `#[doc(hidden)]` (the macros `internal_use!`, `internals_only_use!` and
  `internal!` in `lib.rs`), `keys` becomes a hidden public module, and the
  few items only the tests use exist only with it (or in unit tests). **It
  is not part of the stable API**: semver does not apply to it, and
  anything behind it may change or go away in any release. The tests that
  need it say so in `required-features`; the fuzz workspace turns it on.
  The tests of the crypto provider and the examples need only the public
  API. `dangerous-keylog` and `tls13-prefix` act on the key schedule, so
  they turn on `unstable-internals` and are outside the stable API too:
  there is no key log of a connection yet (a `KeyLog` callback would be a
  later, additive feature).
- **Lints.** In the full build (`server`, `client`, `dtls12`, without the
  internals) `dead_code` applies to the internal layers, so code that
  nothing but a test uses is found (and gated as above). A build without
  part of the handshake leaves parts of them without a caller; there the
  internal modules allow `dead_code` and `unused_imports`, as the
  handshake module already did without `server`. `unreachable_pub` is
  not enabled: with `unstable-internals` the internal items must be `pub`,
  and without it their effective visibility is the crate's. Checked with
  `unnameable_types` that no public signature names an internal type.
- **Documentation.** The overview of the state machines that was the
  documentation of `dtls13-handshake` is now that of `dtls13::server` and
  `dtls13::client`; the module documentation of `codec`, `record`,
  `fragment`, `cookie` and `cert` describes the public part, and the
  examples of the internal layers moved to the internal items they show
  (doctests that run with `unstable-internals`). docs.rs builds with
  every feature (`[package.metadata.docs.rs]`); the internals stay hidden
  there.
- **CI.** The `test` and `clippy` jobs run with all features, internals
  included. The `features` job runs the tests without `mlkem` and without
  `dtls12` with `unstable-internals`, checks the library with it alone,
  and checks the sixty-four combinations without it (the library as users
  build it: clippy on the library, the unit tests and examples, the
  doctests and the documentation with `-D warnings`).
---

## 4. The sans-I/O API

### 4.1 Choice: per-peer connections plus a stateless acceptor

Two shapes were considered:

- **A. One `Endpoint` that multiplexes every peer on a socket.** It owns the
  session table and returns `(address, datagram)` pairs.
- **B. A per-peer `ServerConnection` state machine, plus a shared stateless
  `Acceptor` that answers new clients and hands out a connection only after the
  client's address is validated.** The user owns the table from address (or,
  later, connection ID) to connection.

**Decision: B.** Reasons, from rproxy's needs:

1. **rproxy already owns the session table** and its admission policy: per-port
   and per-prefix caps (/24 and /48), eviction of sessions that have not
   finished their handshake, SNI slots, a newer handshake replacing an older one
   from the same network, metrics, and one tokio task per session. An endpoint
   that owns the table would duplicate all of that or fight it.
2. **Routing happens before a session exists.** rproxy reads the server name
   from the first datagrams to pick a rule. The acceptor exposes the parsed
   ClientHello (SNI, ALPN, versions) and lets the user choose the configuration
   per ClientHello.
3. **Stateless validation first (rproxy #383).** The acceptor holds no
   per-client state (except the bounded pool for fragmented ClientHellos, §5.4)
   and allocates a `ServerConnection` only for a ClientHello with a valid
   cookie. That is exactly the step rproxy cannot do with the `dtls` crate
   today.
4. **Threads.** Connections are independent `Send` values. They can live on
   different threads or tasks with no locks. The acceptor is `Sync` and is
   shared by all receive loops; its cookie keys are derived, not mutated (§3.9).
5. **Generality.** Applications that want the simple shape can wrap B in a small
   `HashMap<SocketAddr, ServerConnection>` (the echo example does this in a few
   lines). The reverse wrapping, B out of A, would not be possible.

A ready-made `Endpoint` built on B may be added to the facade later for users
who want it (Q8). It would not change the crates below it.

### 4.2 Types

```rust
pub struct ServerConfig { /* versions, suites, groups (in preference order), cert resolver,
                             client cert verifier, ALPN, limits, timers, cookie policy, provider */ }
impl ServerConfig {
    pub fn builder() -> ServerConfigBuilder;                                  // default provider (feature aws-lc-rs)
    pub fn builder_with_provider(p: Arc<dyn CryptoProvider>) -> ServerConfigBuilder;
}

pub struct Acceptor { /* cookie keys, config chooser, time provider, pending-hello pool */ }
impl Acceptor {
    pub fn new(chooser: Arc<dyn ChooseConfig>, cookie: CookiePolicy) -> Result<Self, Error>;
    /// Is this datagram the start of a new association (an epoch-0 ClientHello)?
    /// Cheap, no allocation; lets the user route before any lookup work.
    pub fn is_client_hello(datagram: &[u8]) -> bool;
    /// Handle a datagram from an address that has no connection (or a new
    /// ClientHello from one that has, RFC 9147 §5.11).
    pub fn accept(&mut self, now: Instant, peer: &PeerAddr, datagram: &[u8], out: &mut [u8]) -> Accept;
}
pub enum Accept {
    /// Send `out[..len]` to the peer (HelloRetryRequest or HelloVerifyRequest). No state kept.
    Reply(usize),
    /// A fragment of a ClientHello was buffered in the bounded pool.
    Pending,
    /// Address validated: a new connection, which already processed the ClientHello.
    /// `hello` is what routing needs (SNI, ALPN).
    New { conn: Box<ServerConnection>, hello: AcceptedHello },
    /// Dropped; the reason is for metrics only.
    Drop(DropReason),
}
pub trait ChooseConfig: Send + Sync {
    /// Pick (or refuse) the configuration for this ClientHello, e.g. by SNI.
    fn choose(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>>;
}
pub enum CookiePolicy { Always(CookieKeys), Never /* only where amplification is not a concern, RFC 9147 §5.1 */ }

pub struct ServerConnection { /* RecordLayer, Reassembler, Flight, timers, state */ }
impl ServerConnection {
    pub fn handle_datagram(&mut self, now: Instant, datagram: &mut [u8]) -> Incoming<'_>;
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize>;
    pub fn poll_timeout(&self) -> Option<Instant>;
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn poll_event(&mut self) -> Option<Event>;
    /// Seal application data straight into `out` (one datagram). No internal queue.
    /// Bounded by the protocol, not the MTU (see "Application data and the MTU" below).
    pub fn send(&mut self, now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error>;
    pub fn close(&mut self, now: Instant);              // queues close_notify
    pub fn is_handshaking(&self) -> bool;
    pub fn is_closed(&self) -> bool;
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]>;
    pub fn server_name(&self) -> Option<&str>;
    pub fn alpn(&self) -> Option<&[u8]>;
    pub fn negotiated(&self) -> Option<Negotiated>;     // version, suite, group, signature scheme
    pub fn export_keying_material(&self, out: &mut [u8], label: &[u8], context: Option<&[u8]>) -> Result<(), Error>;
    pub fn key_update(&mut self, request_peer: bool) -> Result<(), Error>;
    pub fn memory_usage(&self) -> usize;
    pub fn stats(&self) -> Stats;
}
/// Decrypted application data, in place inside the caller's datagram buffer.
pub struct Incoming<'a> { /* iterator over &'a [u8] slices; then the call is done */ }
pub enum Event {
    HandshakeComplete,
    PeerClosed,                          // close_notify received
    Failed(Error),                       // the connection is dead; drain poll_transmit (it may hold an alert)
    KeyUpdated { epoch: u64 },
    NewAssociationRequested,             // an epoch-0 ClientHello arrived on this address (§5.11)
}
```

Time comes in as `std::time::Instant`. Wall-clock time (certificate validity,
cookie timestamps) comes from a `TimeProvider` trait object in the
configuration, defaulting to `SystemTime::now()`; tests and the simulator
replace it. Randomness comes from the crypto provider.

**Application data and the MTU (as implemented, after M11).** The MTU
(`with_mtu`, `set_mtu`) governs what `poll_transmit` writes: handshake
flights are cut into fragments that fit it, and ACKs and alerts are small.
It does not limit `send`. Application data cannot be fragmented across
records (RFC 9147 §4.4: "DTLS does not support fragmentation of
application data"), so one `send` is one record in one datagram, bounded
by the protocol alone: the client's record_size_limit when it sent one
(RFC 8449 §4; in DTLS 1.3 the limit includes the content type byte, in
DTLS 1.2 it covers the plaintext alone), else 2^14 bytes of data in DTLS
1.2 (RFC 5246 §6.2.1) and 2^14 - 1 in DTLS 1.3. The DTLS 1.3 cap is one
byte under RFC 8446 §5.1 and §5.4 (2^14 bytes of data, a
DTLSInnerPlaintext of 2^14 + 1) on purpose: OpenSSL's DTLS 1.3 receiver
refuses the full size with record_overflow, which ends the connection
(§9.5), and OpenSSL announces no record_size_limit. So a client that
announces none gets DTLSInnerPlaintext of at most 2^14 (the record
layer's send limit is set to 2^14 for it); a client that announces 2^14
+ 1 has said it takes full records and gets 2^14 bytes of data. What the
server accepts is not changed (2^14 + 1, or its own record_size_limit).
The cap was the owner's decision after the interop found the OpenSSL
bug. A record longer
than the path MTU leaves as one datagram that IP fragments (or that a
path with DF set drops): the caller chooses by the length it passes.
Errors: `PayloadTooLarge { max }` past the protocol limit, and
`BufferTooSmall { needed }` when `out` cannot hold the record (data plus
the record overhead); nothing is consumed then. `MAX_RECORD_LEN` (2^14 +
256) is an `out` long enough for any record.

Until this change `send` also bounded the record by the MTU, so a caller
forwarding UDP datagrams (rproxy-api) lost every datagram over about 1170
bytes, or raised the MTU after the handshake and with it the
connection's scratch buffer (sized to the MTU) to 16 KiB per connection.
The record is sealed in place into the caller's `out`, as before, so the
connection keeps no buffer for application data and its memory does not
depend on the record length: an established connection holds about 2.9
KiB (DTLS 1.3) or 2.6 KiB (DTLS 1.2) of `memory_usage()` before and after
sending full 2^14-byte records, against about 18 KiB with the MTU raised
to 2^14 + 256; `send` and `handle_datagram` allocate nothing for records
of any length (tests/allocation.rs, tests/app_data.rs, and a simulator
case with lossy links and a dropping path MTU in tests/simulation.rs). The
AEAD limits of RFC 9147 §4.5.3 and Appendix B count records and assume
records of up to 2^14 bytes, so they hold unchanged, and the
`KEY_UPDATE_RESERVE` rule (§5.8) is applied before sealing as before.

Other stacks do the same. OpenSSL 4.1.1 (`do_dtls1_write` in
ssl/record/rec_layer_d1.c) refuses a write longer than
`ssl_get_max_send_fragment` (ssl/ssl_lib.c): its `max_send_fragment`
setting, 2^14 by default, or the RFC 6066 max_fragment_length a session
negotiated (our server ignores that extension). OpenSSL does not
implement record_size_limit. Otherwise it writes one record whatever the
MTU, which it uses only to fragment handshake messages. webrtc-rs `dtls`
0.17 (`DTLSConn::write`) makes one record per write, with no length
check, and uses its MTU only for handshake fragments; it reads datagrams
into an 8192-byte buffer, so it loses records longer than that. dimpl
0.9 (`send_application_data`) also makes one record per call and uses
its MTU only to pack records into datagrams. Interop (§9.5, "After
M11: application data records"): OpenSSL's s_client sends and receives
records far longer than the MTU in both versions, but OpenSSL's DTLS 1.3
receiver refuses a record with the full 2^14 bytes of data, so towards
OpenSSL in DTLS 1.3 the largest record that works carries 2^14 - 1
bytes, which is what the server sends a client without record_size_limit
(above). dimpl and webrtc-rs exchange records of up to 2^14 bytes with
the server both ways (dimpl announces a record_size_limit of 2^14 + 1 in
DTLS 1.3; webrtc-rs's receive buffer aside).

**Admission before the expensive part (as implemented, after M11).**
`Acceptor::accept` builds the connection (the key exchange, with
X25519MLKEM768 an ML-KEM encapsulation, the CertificateVerify or
ServerKeyExchange signature, the key schedule) before it returns
`Accept::New`, so an embedder's admission checks (session caps, limits
per source, an fd budget) came only after that work, and a host with one
valid cookie could resend its ClientHello2 for the cookie's lifetime to
have it done each time while being refused (found in the review of
rproxy-api#450: 3000 resent ClientHello2s built 3000 connections that
were then refused). `Acceptor::validate` and `validate_requiring_cookie`
take the same path as `accept` and `accept_requiring_cookie` up to the
point where a connection would be built: the cookie (DTLS 1.3 and the
DTLS 1.2 HelloVerifyRequest path), the pool's `Pending`/`PendingAck` and
streamed hellos, the configuration, the binding of ClientHello2 to the
cookie, the negotiation and its alerts, the `WhenNeeded` size rule. Where
`accept` would build, they return `Accept::Validated(Box<ValidatedHello>)`
instead (a new variant; `Accept` is `#[non_exhaustive]`, and `accept`
never returns it). A `ValidatedHello` owns what the build needs (the
ClientHello body, the record and message sequence numbers, the datagram
length for the anti-amplification budget, the chosen configuration, the
cookie's suite, group, `Hash(ClientHello1)` and rebuilt
HelloRetryRequest, or DTLS 1.2's negotiated parameters) and is `Send`.
`ValidatedHello::build(now, out)` parses the hello again from its own
copy, negotiates again (deterministic, cheap) and makes the connection:
`Accept::New`, or `Accept::Reply` with the alert of a refusal found by
the build itself (an invalid key share), or `Accept::Drop`. `accept` is
implemented as the same path with the build done in place, without the
copy, so its output, its allocations and the recorded vectors are
unchanged (every OpenSSL recording also replays byte for byte through
`validate` + `build`, `tests/recorded.rs`; a provider that counts key
exchanges and signatures shows none before `build`, `tests/deferred.rs`).
The routing rules stay: a `ValidatedHello` carries the same
`AcceptedHello` (`may_replace_existing`) the connection would have. Until
it is built `Acceptor::route` knows nothing of it, so the embedder keeps
its pending hellos (and builds in flight) by address and routes as for a
connection: the same hello again (`ValidatedHello::is_retransmission`) is
dropped, another goes to `validate_requiring_cookie` and replaces the
pending one only if `may_replace_existing` (under `WhenNeeded` a spoofed
hello must not displace a legitimate pending one). A value holds a copy
of its ClientHello (up to 16 KiB), and under `WhenNeeded` unvalidated
values come at packet rate, so the embedder bounds them by count and
`memory_usage`, prefers validated ones, and drops stale ones
(`validated_at`, the `now` of the `validate` call). In DTLS 1.3 the build
negotiates again, so `ResolvesServerCert::resolve` is called at
`validate` and at `build` (once with `accept`); a resolver should be
pure, and a `None` at the build gives `Reply` with handshake_failure.
DTLS 1.2 keeps the parameters `validate` negotiated.

### 4.3 How rproxy drives it

```rust
// One receive loop per socket (or per shard with SO_REUSEPORT).
let acceptor = Acceptor::new(chooser, CookiePolicy::Always(cookie_keys))?; // per loop; cookie keys shared
loop {
    let (len, peer) = socket.recv_from(&mut buf).await?;
    let datagram = &mut buf[..len];

    let existing = sessions.get(&peer);
    match existing {
        // Not a ClientHello, or a retransmission of the session's own
        // ClientHello (same random, M8): to the session task.
        Some(s) if !Acceptor::is_client_hello(datagram)
            || Acceptor::client_hello_random(datagram) == Some(s.client_random) =>
            s.tx.send(datagram.to_vec()),
        _ => {
            // RFC 9147 §5.11: a new epoch-0 ClientHello on a known address
            // must prove the address (a cookie) before it can replace the
            // old session; for unknown addresses the cookie policy decides.
            let r = if existing.is_some() {
                acceptor.accept_requiring_cookie(Instant::now(), &peer.into(), datagram, &mut out)
            } else {
                acceptor.accept(Instant::now(), &peer.into(), datagram, &mut out)
            };
            match r {
                Accept::Reply(n) => socket.send_to(&out[..n], peer).await?,   // HRR / alert, stateless
                Accept::Drop(_) => {}                                          // metrics
                Accept::New { conn, hello } => {
                    if existing.is_some() && !hello.may_replace_existing() {
                        return; // never with accept_requiring_cookie; keep the old session
                    }
                    let rule = rules.by_server_name(hello.server_name.as_deref()); // routing
                    if admission.allows(peer, &rule) {                         // rproxy's caps and eviction
                        sessions.insert(peer, spawn_session(conn, peer, rule));
                    }
                }
            }
        }
    }
}

// One task per session.
async fn session(mut conn: Box<ServerConnection>, mut rx: Receiver<Vec<u8>>, backend: Backend) {
    loop {
        while let Some(n) = conn.poll_transmit(Instant::now(), &mut out) { socket.send_to(&out[..n], peer).await; }
        while let Some(ev) = conn.poll_event() {
            match ev {
                Event::HandshakeComplete => verify_policy(conn.peer_certificates()),
                Event::PeerClosed | Event::Failed(_) => return close(conn).await,
                _ => {}
            }
        }
        let deadline = conn.poll_timeout();
        tokio::select! {
            Some(mut d) = rx.recv() => for data in conn.handle_datagram(Instant::now(), &mut d) { backend.send(data).await },
            Ok(n) = backend.recv(&mut bbuf) => { let m = conn.send(Instant::now(), &bbuf[..n], &mut out)?; socket.send_to(&out[..m], peer).await; }
            _ = sleep_until_opt(deadline) => conn.handle_timeout(Instant::now()),
        }
    }
}
```

What this gives rproxy: no per-client allocation before the cookie round trip,
SNI routing from the validated ClientHello, client certificates and the
negotiated parameters from the connection, a hard memory bound per session
(`ServerConfig::limits`, checked by `memory_usage()`), and application data
decrypted in place with no extra copy. The backend side (DTLS again) will use
`ClientConnection` with the same shape.

### 4.4 The echo example

`examples/echo_server.rs` in the facade (milestone M9): a `std::net::UdpSocket`
loop, a `HashMap<SocketAddr, ServerConnection>`, `set_read_timeout` driven by
the earliest `poll_timeout()`, and every application datagram sent back. It is
also the smallest test that the public API is usable without tokio.

As implemented (M9): as above, with `Acceptor::route` for the routing,
`CookieKeys::with_schedule` (keys that rotate on their own), the
certificate chain and key from PEM or DER files, `--client-ca` and
`--require-client-cert` for client certificates (`WebPkiClientVerifier`),
`--mtu`, `--when-needed`, a cap on the table (`--max-connections`, 1000)
and an idle timeout (`--idle-timeout`, 300 s); a failed send drops that
peer only. The interop workflow runs it with each server key type against
three `openssl s_client -dtls1_3` at once, with client certificates.

---

## 5. Security design

### 5.1 Stateless cookies and address validation

- The acceptor answers every ClientHello without a valid cookie with a
  HelloRetryRequest (1.3) or HelloVerifyRequest (1.2) and keeps nothing. RFC
  9147 §5.1 says servers SHOULD do the cookie exchange; `CookiePolicy::Always`
  is the default.
- For 1.3, the cookie carries `Hash(ClientHello1)`, the cipher suite and the
  group requested in the HRR, so the server can rebuild the transcript
  (`message_hash` of ClientHello1, then the HRR bytes, which are a
  deterministic function of the cookie content) when ClientHello2 arrives
  (RFC 9147 §5.1, RFC 8446 §4.4.1).
- For 1.2, the cookie binds the ClientHello fields named in RFC 6347 §4.2.1, and
  the transcript simply starts at ClientHello2 (RFC 6347 §4.2.6).
- The HMAC covers the client's IP and port. A cookie seen by an off-path
  attacker cannot be replayed from another address; a cookie is accepted only
  within its lifetime (30 s default) and two key periods.
- An invalid cookie: 1.3 aborts with illegal_parameter (RFC 9147 §5.1, MUST);
  1.2 treats it as no cookie and sends a fresh HVR (RFC 6347 §4.2.1, SHOULD).
  Both replies are smaller than the ClientHello that caused them.
- Record sequence numbers: in 1.2, the HVR and the first ServerHello reuse the
  ClientHello's record sequence number (RFC 6347 §4.2.1). For 1.3 after a
  stateless HRR, RFC 9147 has no rule; M8 does the same as 1.2 (§3.12, "As
  implemented (M8)"), and so does OpenSSL 4.1.1 (checked in M9).
- The HRR also carries the group choice (§7): if the client did not send a share
  for our preferred common group, the cookie round trip asks for it at no extra
  cost.

### 5.2 Anti-amplification

- Before address validation, the server sends at most three times the bytes it
  received from that address (RFC 9147 §5.1, SHOULD). With cookies on, the only
  pre-validation replies are HRR, HVR and the illegal_parameter alert, all
  smaller than the ClientHello; a test asserts reply size < request size for
  every pre-validation path.
- With `CookiePolicy::Never`, the connection keeps a send budget of 3 x bytes
  received until the handshake completes, and stalls (waits for more client
  datagrams or the timer) when the budget runs out. As implemented
  (`CookiePolicy::WhenNeeded`, M8 and M9): a connection without a cookie is
  made only when two transmissions of its whole first flight fit in the
  budget; a larger flight gets the cookie exchange, because a client that
  sends nothing after a ServerHello (OpenSSL 4.1) neither acknowledges a
  partial flight nor extends the budget (§3.13, "As implemented (M9)").
- No alert is sent in reply to a record that fails deprotection (RFC 9147
  §4.5.2).

### 5.3 Replay window

- One window per epoch (RFC 9147 §4.5.1), 128 records wide by default
  (configurable as a const generic), right edge = highest authenticated
  sequence number.
- The check happens after deprotection, so a failed record does not move the
  window and the discard is not a timing oracle (RFC 9147 §4.5.1).
- Property tests (§9) check the invariants: no sequence number is accepted
  twice; anything left of the window is refused; acceptance does not depend on
  arrival order within the window.

### 5.4 Memory bounds

Every buffer that grows with peer input has a limit in `ServerConfig::limits`,
and `memory_usage()` reports the sum. Defaults (to tune with measurements):

| Bound | Default | Why |
|---|---|---|
| ClientHello size | 8 KiB | A hybrid ClientHello is around 1.4 KB; two hybrid shares about 2.7 KB |
| Other handshake messages from the client | 16 KiB (Certificate), 1 KiB (others) | Client certificate chains are the only large message |
| Reassembly buffer per connection | 24 KiB, of which 8 KiB for messages past the next one | One flight; messages more than 8 ahead of `next_seq` are dropped (M6: 8, not 4, see §3.8 "As implemented") |
| Pending ClientHello pool (acceptor, before validation) | 2 fragments and 8 KiB per address, 1 MiB in total, 2 s lifetime, oldest evicted first. As implemented (M10, §7, "As implemented"): 4 hellos and 16 KiB per address, hellos up to 8 KiB, 1 MiB in total with 2 KiB charged per hello on top of its length (1.5 KiB since the streaming change) (the measured heap stays within the charge), 10 s from the first fragment; hellos of 256 bytes and up; a new hello takes room only from one that received fewer bytes per byte charged, or from one older than 2 s As implemented (streaming, §7, "As implemented (streaming)"): a budget of 2 MiB, a quarter of it reserved for buffered ClientHello2s of addresses sent a HelloRetryRequest in the last 30 s (4096 addresses remembered, 64 KiB of the budget); a ClientHello1 under `CookiePolicy::Always` streamed for about 1.7 KB whatever its length, fragments past a gap dropped (64 bytes held); 5 s without new bytes (a keepalive), 20 s at most; the other rules as in M10 | Fragmented hybrid ClientHellos (§7) must be reassembled before the cookie can be computed or checked |
| Outgoing flight | Shared `Arc` for the Certificate message; per-connection bytes only for ServerHello, EncryptedExtensions, CertificateVerify, Finished (about 1.5 KB with a hybrid share) | |
| ACK tracker | 64 record numbers | ACKs are best effort (RFC 9147 §7) |
| Epochs kept for reading | 3 (previous, in use, next; M5, §3.7) | RFC 9147 §8 requires keeping pre-update keys until the new ones are used; the next epoch's keys are installed when the peer's KeyUpdate arrives |
| Client before the server's keys are confirmed (M13) | `ClientConnection::memory_usage` counts all of it: the server's epoch-0 messages in reassembly (32, 64 KiB in all), 16 ServerHello candidates (a trial read layer each), 16 HelloRetryRequests with their ClientHello2s, 16 KiB of kept protected records; with DTLS 1.2 also 16 ServerHello candidates and 16 whole messages of flight 4 (64 KiB in all), the flights already ruled out (1024) and the earlier ClientHello2s (3). The fuzz target checks under 256 KiB | Unprotected input is never fatal, so what it may leave is bounded instead (§3.12, "As implemented (M13)") |

Targets: under 32 KiB per connection at the peak of a handshake with default
limits, under 4 KiB once established (keys, two replay windows, counters). A
test sums `memory_usage()` and also measures real heap use with a counting
global allocator. The user's own session cap times the per-session bound gives
the global bound; the acceptor's pool has its own global cap.

### 5.5 Timeouts and retransmission limits

- Timer per RFC 9147 §5.8.2 (1.2: RFC 6347 §4.2.4.1): 1 s initial, doubling,
  capped at 60 s by default; configurable (rproxy may want a shorter cap). 1.5 x
  RTT once an RTT sample exists; reset to the initial value after 10 x timer of
  idleness.
- Maximum 7 retransmissions of a flight (configurable), and an overall handshake
  deadline (default 30 s, configurable) after which the connection fails with
  `HandshakeTimeout`.
- At most 10 records per transmission burst (RFC 9147 §5.8.3).
- A peer that keeps retransmitting its flight triggers at most one resend of our
  flight per timer period, so the peer cannot make us an amplifier after
  validation either.
- 1.3: the final client flight is acknowledged with an ACK, and the server
  leaves the handshake state when the client's Finished verifies. 1.2: the
  server keeps its last flight until a timer passes, to answer a retransmitted
  client Finished (RFC 6347 §4.2.4).
- RFC 9147 §5.11: an epoch-0 ClientHello on an address with a live connection
  goes through the acceptor; the old connection is dropped only when the new one
  is validated (cookie) or completes, which the API exposes as
  `Event::NewAssociationRequested` plus the user's replace step. As
  implemented (M8, M9): `Acceptor::route` returns
  `Route::AcceptRequiringCookie` for such a ClientHello, and only a
  validated new connection replaces the old one
  (`AcceptedHello::may_replace_existing`); `NewAssociationRequested` is
  seen only by routers that do not use `route`.

### 5.6 Constant time and secrets

Handled by the primitives (aws-lc-rs): AEAD tag checks, HMAC, ECDH, ECDSA and
Ed25519, ML-KEM decapsulation (implicit rejection per FIPS 203).

The protocol code must not branch on secrets:

- Finished verify_data and cookie tags are compared with the provider's
  constant-time comparison (`ct_eq`), never `==`.
- DTLS 1.3 inner plaintext padding: the content type is found by scanning the
  decrypted record from the end, only within the AEAD output, and an all-zero
  plaintext is an unexpected_message error (RFC 8446 §5.4). The scan time
  depends on the padding length; padding is not treated as a secret (RFC 8446
  §5.4 leaves padding policy to the application).
- Record deprotection failures all return the same error and take the same
  path (silently dropped), whatever the cause.
- No RSA and no CBC: no padding oracles to defend.
- Secrets (traffic secrets, keys, the cookie master secret, the 1.2 pre-master
  and master secrets, shared secrets) are `Zeroizing` and never in `Debug`
  output or errors.
- What is public and may be branched on: lengths, record numbers after
  deprotection, message types, the negotiated parameters.
- Signature public keys: ECDSA keys must be uncompressed points, and
  Ed25519 keys must be canonical (y < p) and **not of small order**.
  Decided by the owner (M3 review): RFC 8032 §5.1.7 verification without
  the cofactor accepts the signature (R = identity, S = 0) for every message
  under the identity key, and aws-lc-rs accepts small-order keys. The
  crate compares the key's y-coordinate with the five y values of the 8
  small-order points and refuses y >= p (`check_ed25519_public_key`), the
  "strict" policy of ed25519-dalek's `verify_strict`. Mixed-order keys are
  left to the provider. Wycheproof's "acceptable" SmallOrderPublicKey cases
  are must-reject in the conformance suite.
- Known limits of wiping secrets (Rust and the provider, not fixable with
  `forbid(unsafe_code)`):
  - Moving a `Secret`, `Tag` or `SharedSecret` (returning it, putting it in
    a struct) may leave a copy of its bytes on the stack that is not wiped:
    only the final location is zeroized on drop. Keep secrets behind a
    reference or a `Box` where it matters.
  - aws-lc-rs's `hmac::Tag` is `Copy` and not wiped. The provider avoids it
    and writes HMAC outputs (HKDF-Extract PRKs, Finished values, DTLS 1.2
    P_hash blocks) with `hmac::sign_to_buffer` straight into a wiped buffer,
    then copies them into a `Secret` or `Tag`; multi-part inputs are joined
    in a wiped buffer first. aws-lc-rs's own internal copies (the PRK copied
    into `hkdf::Prk` for HKDF-Expand, its EVP contexts) are out of reach.

### 5.7 Alerts

- Fatal alerts are sent once (alerts are not retransmitted, RFC 9147 §5.10),
  protected under the current epoch when keys exist, plaintext otherwise. A new
  alert is generated if the offending message is received again.
- No alerts for records that fail deprotection or for anything received before
  address validation, except the illegal_parameter that RFC 9147 §5.1 requires
  for a bad 1.3 cookie. (M8: with `CookiePolicy::WhenNeeded`, which skips the
  cookie where amplification is not a concern, a hello that cannot be served
  gets its alert at once; §3.12, "As implemented (M8)".)
- Records after a valid close_notify's epoch and sequence number are ignored
  (RFC 9147 §5.10).
- Received warning-level alerts in 1.2 other than close_notify and
  no_renegotiation are ignored; in 1.3 all alerts except close_notify and
  user_canceled are fatal (RFC 8446 §6).
- A peer that persistently sends bad messages is disconnected (RFC 9147 §5.10).

### 5.8 Key update and epoch limits

- Per-key counters of sealed records and of records that failed authentication
  (RFC 9147 §4.5.3 MUST count failures).
- Limits per suite: AES-GCM sealing limit 2^24.5 full-size records (RFC 8446
  §5.5); ChaCha20-Poly1305 none below the 48-bit sequence space; failed
  authentication 2^36 for both (RFC 9147 §4.5.3). We start a KeyUpdate well
  before the sealing limit (default at 2^23 records) and with
  `update_requested` before the failure limit; we close if a limit is reached
  anyway.
- KeyUpdate per RFC 9147 §8: no new keys and no second KeyUpdate until the
  previous one is acknowledged; the old read keys are kept until a record
  decrypts with the new ones.
- Epochs never wrap (RFC 9147 §4.2.1, §6.1): the connection fails instead.
  Sequence numbers never wrap: KeyUpdate first, failure if impossible.
- A peer's KeyUpdates are rate-limited (one in flight; a configurable maximum
  rate), because each one costs HKDF work.
- DTLS 1.2 has no key update: the connection is closed before a sequence number
  or AEAD limit is reached.

### 5.9 Downgrade protection

- When both versions are enabled and a client offers DTLS 1.3 in
  supported_versions, the server picks 1.3.
- When the server negotiates 1.2 while it supports 1.3, the last 8 bytes of
  ServerHello.random are `44 4F 57 4E 47 52 44 01` (RFC 8446 §4.1.3, applied
  to DTLS by RFC 9147 §5.3 and §13).
- The client (later) checks the sentinel and aborts with illegal_parameter.
- A 1.3 ClientHello with a non-empty legacy_cookie is refused with
  illegal_parameter (RFC 9147 §5.3).
- DTLS 1.2 requires extended master secret (RFC 7627). Verified in M4: RFC
  9846 §9.3 does not mention it, but RFC 9325 §3.5 requires TLS 1.2
  implementations to support it, and `dtls13-keys` derives no other master
  secret (§3.10, "As implemented").

---

## 6. Certificates

**Server certificates** are supplied by the user: a DER chain and a private key
(PKCS#8, or SEC1 for EC keys) loaded through the crypto provider into an
`Arc<dyn SigningKey>`. ECDSA P-256 (ecdsa_secp256r1_sha256), ECDSA P-384
(ecdsa_secp384r1_sha384) and Ed25519 (ed25519). A `ResolvesServerCert`
chooses the `CertifiedKey` per ClientHello (by SNI and by the signature schemes
the client offers). A simple resolver for one certificate and an SNI map are
provided. The Certificate message body is encoded once per `CertifiedKey` and
shared, which keeps per-session memory down.

**Client certificates** are optional. `ClientCertVerifier` decides whether to
request one, whether it is mandatory, which CA names to hint, and how to verify
the chain and the CertificateVerify signature. The default
`WebPkiClientVerifier` uses **rustls-webpki** (ISC) with roots in
`rustls-pki-types` (MIT/Apache-2.0) types, optional CRLs, and the
signature algorithms of the configured provider. After the handshake, the
verified chain is available from `peer_certificates()` so the application can
apply its own policy (rproxy logs the client CN and checks it against the
rule).

**Server certificate verification** on the client side (later) gets a
`ServerCertVerifier` trait with a webpki default, using the server name from
the configuration.

Why rustls-webpki: maintained by the rustls project, permissively licensed,
used widely, and already uses `rustls-pki-types`, whose types are the common
currency in the Rust TLS ecosystem. It does path building and name checks;
the provider trait supplies the signature verification algorithms.

---

## 7. Hybrid ML-KEM key exchange

### 7.1 Sizes (RFC 10024 §4)

| Group | Client share | Server share | Shared secret | Order |
|---|---|---|---|---|
| X25519MLKEM768 (0x11EC) | 1216 = 1184 (ML-KEM ek) + 32 (X25519) | 1120 = 1088 (ML-KEM ct) + 32 | 64 = ML-KEM ss + X25519 ss | ML-KEM first |
| SecP256r1MLKEM768 (0x11EB) | 1249 = 65 + 1184 | 1153 = 65 + 1088 | 64 = ECDHE + ML-KEM | ECDHE first |
| SecP384r1MLKEM1024 (0x11ED) | 1665 = 97 + 1568 | 1665 = 97 + 1568 | 80 = ECDHE + ML-KEM | ECDHE first |

The server must run the FIPS 203 §7.2 encapsulation key check and abort with
illegal_parameter on failure, and must apply the X25519 all-zero check (RFC
10024 §4.2, §4.3). The first milestone implements X25519MLKEM768; the other two
are cheap to add once the provider supports them (aws-lc-rs ML-KEM-1024
support to verify).

### 7.2 ClientHello fragmentation

A ClientHello with an X25519MLKEM768 share and an X25519 share is around 1.4 KB
(estimate: 1216 + 36 bytes of shares plus about 150 to 250 bytes of other
fields and extensions, plus 25 bytes of DTLS headers). That exceeds the 1200
bytes many stacks assume as a safe datagram size, so clients often fragment it
across two records and two datagrams (RFC 9147 §5.5). Consequences for the
server:

- The ClientHello must be reassembled **before** the cookie can be computed
  (1.3 needs `Hash(ClientHello1)`) or checked (the cookie extension can be in
  any fragment). This is the one place where state precedes validation, so it
  gets its own bounded pool in the acceptor (§5.4): per-address and global byte
  caps, a short lifetime, oldest-first eviction, and no reply of any kind until
  the hello is complete. A spoofer can occupy the pool but cannot grow it, and
  legitimate unfragmented hellos never touch it.
- Fragments must be consistent (same type and length; overlaps with identical
  bytes only).
- The acceptor's reply to a fragmented ClientHello1 is still one small HRR.

### 7.3 HelloRetryRequest interplay

- The cookie HRR is sent anyway with the default policy. If the client offered
  X25519MLKEM768 in supported_groups but sent a key share only for X25519 (a
  common way for clients to keep the first ClientHello small), the server puts
  `key_share(selected_group = X25519MLKEM768)` in the same HRR. The client then
  sends ClientHello2 with only the hybrid share. No extra round trip.
- RFC 8446 §4.1.4: the HRR must not select a group the client already sent a
  share for, and must change something. With a cookie the HRR always changes
  something (the cookie), so when the client's existing share is acceptable the
  HRR has the cookie only.
- Without a cookie exchange (`CookiePolicy::Never`), the server uses a share the
  client sent for any acceptable group rather than paying an extra round trip,
  unless `require_post_quantum` is set, in which case it sends an HRR for the
  hybrid group or fails with handshake_failure if the client does not support
  it.
- ClientHello2 after an HRR with a key_share has one share, so it is smaller;
  after a cookie-only HRR it repeats the same shares (and is fragmented the same
  way).
- RFC 8446 §4.1.4: a second HRR in the same connection is a protocol error; the
  server never sends one (the stateless design makes this structural: an
  acceptor that gets a valid cookie never replies with HRR).

### 7.4 Group preference

Default server preference, applied to the groups both sides support:

1. X25519MLKEM768 (with the `mlkem` feature)
2. X25519
3. secp256r1
4. secp384r1

The server picks by its own preference, not the client's order (configurable).
SecP256r1MLKEM768 and SecP384r1MLKEM1024 can be enabled when implemented.
X25519MLKEM768 is DTLS-OK per the IANA registry (RFC 10024 §7.1), so DTLS 1.3
uses it like TLS 1.3. DTLS 1.2 never uses hybrid groups (they are TLS 1.3-only
named groups).

### 7.5 Server flight size

ServerHello with a 1120-byte share, plus EncryptedExtensions, Certificate (an
EC chain is typically 1 to 2 KB), CertificateVerify and Finished: about 3 to 4
KB, i.e. 3 or 4 datagrams. With cookies on, the address is already validated,
so the 3x limit does not apply. With `CookiePolicy::Never`, a 1.4 KB ClientHello
gives a 4.2 KB budget, which normally suffices; otherwise the flight waits.

### As implemented (M10)

Differences from §7.1 to §7.5 and from §5.4, and why. The rules were
checked against the RFC texts (RFC 10024 §4, §7; RFC 9147 §5.1, §5.5,
§5.8.2, §5.11; RFC 8446 §4.1.2, §4.1.4, §4.2.8; FIPS 203 §7.2; fetched
2026-12-09).

- **The group** was already in `dtls13-crypto` (M3: `X25519MlKem768`,
  ML-KEM first in the client share, the server share and the secret,
  which RFC 10024 §4.1 to §4.3 confirm; the FIPS 203 §7.2 key check and
  the all-zero X25519 check on both sides). M10 adds known-answer tests
  (`dtls13-crypto/tests/hybrid_kat.rs`): RFC 10024 has no test vectors,
  so the hybrid values are built from the NIST ACVP ML-KEM-768 cases and
  the RFC 7748 §6.1 X25519 example, on the server side (the hybrid with
  the vectors' encapsulation results) and the client side (aws-lc-rs
  decapsulating the vectors' keys, modified ciphertexts included); the
  provider's own group against the same keys; and its refusals (the
  ACVP `encapsulationKeyCheck` cases, the small-order X25519 points, every
  wrong length, a client's all-zero result and wrong ciphertext length).
  OpenSSL 4.1.1 decapsulating the server's encapsulations is the interop
  matrix (§9.5).
- **Default groups** (`DEFAULT_GROUPS`, the `mlkem` feature of
  `dtls13-handshake` and of the facade, on by default): X25519MLKEM768,
  X25519, secp256r1, secp384r1, as §7.4 planned. Without the feature the
  hybrid group is not a default but can be configured. The decision for
  the first place: with the default `CookiePolicy::Always` the cookie
  HelloRetryRequest is sent anyway, so asking a client that lists the
  hybrid group but sent only an X25519 share (§7.3) costs no round trip,
  and the address is validated before the server sends its 1120-byte
  share, so the amplification limit does not apply to the flight. Under
  `CookiePolicy::WhenNeeded` the rule of M9 (§3.13: two transmissions of
  the whole first flight in three times the ClientHello) decides, and
  with the hybrid share it usually asks for the cookie: OpenSSL's
  1480-byte hello gives a budget of 4440 bytes, the hybrid flight with a
  P-256 chain is 2325 bytes (case `no_cookie_hybrid`). A client's share
  for a less preferred group is taken without a HelloRetryRequest when
  the cookie is skipped (§7.3); `require_post_quantum` of §7.3 and Q6 is
  not a separate switch: `with_groups(&[X25519_MLKEM768])` is that
  policy.
- **The HelloRetryRequest group request** (§7.3) was in place since M8
  (`choose_hrr`: the server's most preferred group the client lists,
  requested only without a share for it); M10 tests it with the hybrid
  group both ways, in memory and against OpenSSL (`hrr_to_hybrid`: an
  X25519 share, X25519MLKEM768 listed; `hrr_from_hybrid`: a hybrid share
  alone, a server without the group asks for P-256).
- **The pending ClientHello pool** (`pool.rs`; `Accept::Pending`,
  `PoolConfig`, `Acceptor::with_pool_config`, `pending_hellos`,
  `pending_bytes`, `expire_pending`). A ClientHello whose first record
  holds all of it takes the stateless path of M8 and never touches the
  pool (and still allocates nothing). Otherwise every ClientHello
  fragment of the datagram's unprotected handshake records (at most 8)
  goes to a pending hello keyed by address, `message_seq` and claimed
  length, reassembled by `dtls13-fragment` as `Protection::Unprotected`
  (last writer wins on conflicting bytes; never an error). When the
  hello is whole it leaves the pool and is answered exactly as an
  unfragmented one: a HelloRetryRequest, a connection after a valid
  cookie (checked only now, the cookie may be in any fragment), or an
  alert, with the record number of its last record (§3.12) and within
  three times the bytes of the datagrams that added to it (each datagram
  counts for one hello at most, so all replies to an address stay within
  three times all it sent). Nothing is sent for a fragment.
  - **Bounds.** Each pending hello is charged its claimed length plus
    `ENTRY_OVERHEAD` before its buffer is allocated (whole and zeroed,
    the claimed length). `ENTRY_OVERHEAD` is 2 KiB: everything but the
    body (the reassembler with its limits, message slot and up to 32
    ranges; the entries in the pool's maps and their spare capacity),
    measured with a counting allocator at about 1.8 KB for the costliest
    hello (`tests/pool_memory.rs`: with the pool full of the costliest
    hellos, the live heap stays within the bytes charged, and once they
    expire the maps give their memory back). It was 1 KiB at first; the
    review of the M10 pull request measured about twice the charge.
    Defaults: hellos of 256 bytes to 8 KiB (`DEFAULT_POOL_MIN_HELLO_LEN`,
    `DEFAULT_MAX_CLIENT_HELLO_LEN`, Q2), 4 hellos and 16 KiB of claimed
    length per address, 1 MiB in all (at most 455 hellos, all of the
    shortest; about 290 of OpenSSL's 1.5 KB hellos), 10 s from the first
    fragment, however many follow.
  - **The shortest hello taken: 256 bytes** (second review of the M10
    pull request). Only a ClientHello longer than the client's datagrams
    is fragmented. A DTLS 1.3 ClientHello with one X25519 share is about
    180 to 240 bytes (OpenSSL 4.1.1, the test client); a client would
    have to send datagrams below 256 bytes to fragment it, far below
    every path's minimum (576 bytes for IPv4, 1280 for IPv6). The hellos
    that need the pool (X25519MLKEM768, 1.4 KB and up) are far longer,
    while short claims are the cheapest way to take room: they are
    refused (`PoolConfig::min_hello_len`).
  - **Eviction: by bytes received per byte charged** (reviews of the
    M10 pull request). A hello's *score* is the bytes received so far
    (what the reassembler holds) divided by what the pool charges for it,
    its claimed length plus `ENTRY_OVERHEAD`: what the sender paid against
    what the pool pays. A new hello, scored by its first fragment, may
    evict, first within its address and then in the whole pool: any hello
    older than `STALE_AFTER` (2 s; a genuine hello is usually whole within
    a round trip, or waits for a retransmission), the oldest first;
    otherwise the hello with the lowest score, the newest among equal
    scores, and only if it scores below the new one. A tie keeps the hello
    already there, and a new hello that deserves no room is refused and
    evicts nothing.
    - The first version evicted the oldest hello of the pool: a 26-byte
      datagram with a one-byte fragment claiming 8 KiB was charged 9 KiB
      (about 350 times what it cost to send), and 114 of them between
      the two fragments of a genuine hello pushed it out.
    - The second scored the share of the *claimed length* received,
      ignoring the overhead: a claim of 100 bytes with 99 sent scored
      0.99 for about 111 bytes on the wire and 2148 bytes charged, so
      one host (no spoofing; 122 ports, four hellos per datagram with
      message_seq 0 to 3) filled the pool with 488 such hellos and every
      genuine first fragment (a score of about 0.8) was refused; renewed
      every 2 s that cost about 30 KB/s, and a ladder of claims (100,
      101, 102 ...) evicted genuine hellos before staleness at about
      350 kbit/s.
    - Now, with the overhead in the score and claims below 256 bytes
      refused, a hello scores at most `length / (length + 2048)`. A
      genuine first fragment of a 1472-byte datagram, for OpenSSL's
      1480-byte hello, scores about 0.41; the test client's 1150 bytes of
      a 1450-byte hello about 0.33. To outrank it a forged hello must
      claim about 1.4 KB and send nearly all of it, so its wire cost is
      at least about 0.4 of what it is charged. Holding the whole pool
      then means about 260 hellos of 2 KB renewed every 2 s: about 260
      KB/s, 2 Mbit/s (the test `what_it_costs_to_hold_the_pool`), and
      the cost grows with `max_bytes` (16 MiB: about 32 Mbit/s).
      Nothing cheaper displaces a genuine hello: floods of short claims,
      of nearly complete short claims (the review's 488-hello fill, also
      1.999 s after it) and the ladder of claims all leave the genuine
      hello in place (`a_flood_between_the_fragments_of_a_hello`, up to
      20,000 one-byte claims of 8 KiB;
      `nearly_complete_short_claims_do_not_outrank_a_genuine_hello`;
      `a_ladder_of_claims_does_not_push_out_a_genuine_hello`).
      Unfragmented hellos never use the pool.
    - Within an address the first version also evicted the older of two
      equal hellos, usually the genuine one, and never the new one.
  - **Why 10 s, not 2 s** (§5.4 said 2 s). A client resends its
    ClientHello after 1, 3 and 7 s (RFC 9147 §5.8.2), and the fragments of
    every resend join the pending hello; with 2 s, a hello whose fragments
    were lost had to arrive whole in one resend after the first two, and
    the simulator showed hybrid handshakes failing at 50 % loss that
    complete with 10 s. The lifetime does not raise the memory bound
    (the byte limits do); it only says how long a hello waits when
    nothing presses on the pool.
  - **Why the length is part of the key** (an earlier version replaced
    a pending hello by any fragment that claimed another length, the
    reassembler's "last writer wins"). Found in the simulator: forged
    ClientHello fragments of other lengths reset the genuine hello again
    and again, and at a 300-byte MTU it never completed. Now a forgery of
    another length is another pending hello, ranked as above.
  - **Security analysis.** The pool is the only state the acceptor keeps
    before an address is validated, and it is unauthenticated.
    *Memory*: bounded as above, whatever arrives (proptests and the fuzz
    target `acceptor_pool` check the bounds after every step;
    `tests/pool_memory.rs` the real heap).
    *Amplification*: no reply before a hello is whole; the reply is the
    one the whole hello gets (a proptest: any fragmentation, order and
    duplicates of a genuine hello give the HelloRetryRequest the whole
    hello gets) and stays within three times the bytes that carried it.
    *State*: a pending hello never answers anything by itself and is
    never trusted: a whole hello goes through the cookie check like any
    other, so the pool cannot make a connection without a cookie bound to
    the address. *Floods*: see "Eviction" above. Unfragmented hellos are
    never affected. An operator under such a flood can shrink the
    lifetime or the per-hello limit, or turn the pool off (`max_bytes`
    0). *Residual risk*, as for every unprotected flight (§3.8, "As
    implemented (M6)"): an attacker who knows the client's address and
    port and the hello's exact length can send a fragment that fills a
    missing range with garbage; the hello is then garbage (dropped as
    malformed, or answered with a HelloRetryRequest whose cookie binds
    the garbage, so ClientHello2 gets illegal_parameter, or a connection
    made from a hello the client never sent, which the routing below
    replaces once the client retransmits). Such an attacker can also
    forge the server's unprotected ServerHello or alerts towards the
    client, so the pool adds no new capability. The same mixing can join
    fragments of two genuine hellos of the same address, `message_seq`
    and length, for example a client that restarts from the same port
    within 10 s of an earlier attempt (seen in the simulator).
  - **Routing** (`Acceptor::route`). A retransmitted ClientHello
    fragment other than the first carries no random, so M9's rule (same
    random, to the connection) sent it to the acceptor. A connection now
    keeps its ClientHello during the handshake (at most one hello, freed
    when the handshake completes). Until a record of the client
    deprotects, `route` sends every fragment of that `message_seq` and
    length to the connection, which compares its bytes: a match is a
    retransmission (the flight is resent, rate-limited); the first
    mismatch makes the connection *disown* its hello, and from then on
    all of that hello's fragments go to `accept_requiring_cookie`. So a
    connection made from a hello that the pool joined wrongly is
    replaced by the validated connection of the client's next whole
    retransmission (RFC 9147 §5.11; the test
    `a_wrongly_joined_hello_is_replaced`, the review's probe). The first
    plan (route by bytes alone) did not recover: the fragments that
    matched went to the bad connection and only the one that differed
    to the pool, which never completed it (review of the M10 pull
    request). A restarted client of the same port and hello length is
    handled the same way (`a_restart_during_the_handshake_replaces_the_connection`,
    one retransmission later). Once a record of the client deprotects,
    the client has the keys of this connection's ServerHello, so its
    hello is confirmed: only fragments with its bytes go to the
    connection, and nothing disowns it (a forged fragment, then a
    replayed ClientHello2, cannot reset a handshake the client is
    completing). Fragments of another length go to the acceptor.
    Residual (second review): before the client has the keys, one forged
    fragment of the exact length disowns the hello for good, so the
    client's next retransmission, though byte for byte the connection's
    own, goes to the acceptor and builds a validated connection that
    replaces it. A client retransmits ClientHello2 only while it has no
    ServerHello, so it takes the new connection's flight; the cost is one
    more connection (key exchange and signature) per forgery, and a
    stall only if a delayed datagram of the old flight reaches the
    client before the new one. The forger must know the address, the
    port, the hello's length and the moment. Re-claiming the hello on a
    byte-identical fragment would undo the recovery above (those
    fragments are exactly the ones the pool needs), so it is not done. After
    the handshake a first fragment is recognised by its random, as
    before.
  - **SO_REUSEPORT.** The pool is per acceptor, and an acceptor per
    receive loop: the kernel hashes a client's 4-tuple to one socket, so
    all of a hello's fragments reach the same pool.
- **Measured sizes** (OpenSSL 4.1.1, §7.2 and §7.5 estimated them).
  OpenSSL's default ClientHello is 1480 bytes (shares for X25519MLKEM768
  and X25519), its ClientHello2 after a cookie-only HelloRetryRequest
  1560; X25519MLKEM768 alone 1424 and 1504. With `-mtu 1500` (1472-byte
  datagrams) it sends 1472 + 33 and 1471 + 114 bytes. The
  HelloRetryRequest is 151 bytes (159 with a key_share request). The
  server's hybrid flight with the P-256 chain is 2325 bytes: two
  datagrams at MTU 1200 (the ServerHello alone is 1205 bytes, so its
  record is split) or at 1472.
- **The echo example** handles `Accept::Pending`; the interop workflow
  runs it with three `s_client -mtu 1500` at once (fragmented hybrid
  hellos, the server at `--mtu 1472`).
- **Not done**: SecP256r1MLKEM768 and SecP384r1MLKEM1024 (§10, later).

### As implemented (streaming)

A structural change to the pool of M10 (above), all of it settable. The
rules were checked against RFC 9147 §5.1, §5.5, §5.8.2, §7, §7.1, §7.3 and
RFC 8446 §4.1.2, §4.4.1 (fetched 2026-12-10).

- **Why.** With `CookiePolicy::Always` a ClientHello1 always gets a
  HelloRetryRequest, so its key share (1216 bytes of a hybrid hello) is
  never used. M10 nevertheless buffered all of it and charged its claimed
  length plus `ENTRY_OVERHEAD` (3.5 KB for OpenSSL's 1480-byte hello), so
  a 1 MiB pool held about 290 hellos and holding it cost a forger about
  2 Mbit/s.
- **Streaming ClientHello1** (`stream.rs`, `PoolConfig::streaming`, on).
  A new pending hello is streamed when the acceptor requires a cookie for
  it (`CookiePolicy::Always`, or `accept_requiring_cookie`), its first
  fragment starts the hello, and the pool does not remember sending a
  HelloRetryRequest to its address. Its bytes are taken in order into
  `Hash(ClientHello1)` (RFC 8446 §4.4.1, the handshake header first) and
  the 16-byte binding of `hello::retry_binding` (the hash of the fields a
  ClientHello2 must repeat), and into a parser that checks what the codec
  checks (`ClientHello::decode_exact_with`, `Limits::DEFAULT`: every
  length, every typed extension of the ClientHello, 64 extensions at most,
  no type twice, 16 key shares at most, one per group, one server name per
  type) and keeps only what the reply reads: random, legacy_session_id,
  the TLS 1.3 suites offered, whether DTLS 1.3 is offered, the first 32
  groups and 16 key share groups (not the shares), and, unless the
  acceptor has one fixed configuration, what `ChooseConfig` reads
  (server_name, the first 64 signature schemes of each list, and the ALPN
  and certificate_authorities lists, 256 bytes each). Bytes the codec
  would refuse drop the hello at once (`DropReason::Malformed`). When the
  hello is whole, a small ClientHello with those fields (the *skeleton*)
  goes through `Hello::parse`, `ChooseConfig` and `choose_hrr` like any
  other, and the HelloRetryRequest is built from the streamed hashes: the
  bytes the whole hello gets (a proptest compares the parser, the
  hashes, the binding and every field `ChooseConfig` reads with the codec
  and `retry_binding` on arbitrary and damaged hellos, `stream.rs`; others
  the reply for any cuts and duplicates, `tests/pool.rs`).
  - **The binding is SHA-256 whatever the suite** (it was the suite's
    hash): only this server reads it back, from its own cookie, and one
    hash function means one context for it. The cookie of a SHA-384 suite
    changed: the recording `p384_aes256` was made again.
  - `Hash(ClientHello1)` starts when the client's cipher_suites are read,
    from the prefix kept until then (256 bytes at most; a longer one makes
    the hello a fallback, below), with only the hashes a suite the server
    could choose needs (with `Acceptor::with_config`: the one it will
    choose).
    The provider is `ChooseConfig::provider` (the configuration's with
    `with_config`), else aws-lc-rs, or `Acceptor::with_crypto_provider`
    (for a FIPS provider). A suite whose hash the provider lacks does not
    fail the hello: it is answered after its retransmission (below).
  - **What the stream cannot answer exactly** is not answered from it:
    an ALPN or certificate_authorities list longer than what is kept (a
    `ChooseConfig` would see less than in the whole hello, and could
    choose another configuration than for ClientHello2, which is parsed
    whole), more than 8 server name types, a prefix longer than 256
    bytes, a missing hash, or a cookie (a
    ClientHello2, below). The pool then remembers the address, the hello
    is dropped (`DropReason::RetryBuffered`) before `ChooseConfig` is
    asked (a chooser that routes on a name the skeleton lacks would refuse
    every transmission: the re-review's probe,
    `a_chooser_never_sees_a_cut_name_list`), and the client's
    retransmission is buffered whole and answered as usual, one
    retransmission timeout later.
  - **Unauthenticated bytes.** A streamed hello cannot replace bytes it
    has taken (M10's buffered hello does, last writer wins), so forged
    fragments are handled by rules of their own (the review of this
    change found two poisonings):
    - a fragment at offset 0 that is not the head taken starts the hello
      again from it, so the client's own head wins in the end (a forged
      head planted before the client's was otherwise kept, and ClientHello2
      failed against its cookie);
    - every fragment taken is remembered as a range with 32 bits of a
      keyed hash (8 at most); a fragment of the same range with other
      bytes drops the hello (which of the two is forged is not known), and
      the client's retransmission rebuilds it;
    - a fragment that starts within the bytes taken but is not a range
      seen is not taken (its overlap cannot be checked); a client whose
      path MTU changed resends from a new head, which starts the hello
      again;
    - nothing is held out of order before the first bytes are taken, a
      held fragment is used only if it starts exactly where the bytes
      taken end, and a held fragment of the same offset is replaced (a
      forged 64-byte fragment at the client's boundary, planted before the
      head, was otherwise taken: a wrong `Hash(ClientHello1)`, found only
      at Finished).
    *Residual*: a forged fragment that starts exactly where the bytes
    taken end and arrives between the client's head and its next fragment
    (the same flight, microseconds apart) is taken, and so is a forged
    fragment of the same offset that replaces a held one before the gap
    closes; the hello then completes with the
    forged bytes (the client's Finished fails, the client restarts) or is
    dropped when the client's own fragment of that range arrives. The
    forger must know the address, the port, the hello's length, the
    fragment boundary and the moment; as in M10 such a forger can also
    forge the server's unprotected HelloRetryRequest or alerts.
  - **Out of order.** A fragment past the bytes taken is held if it fits
    in `PoolTuning::max_out_of_order_bytes` (64, two fragments at most,
    charged when first used), else dropped; the client's retransmission
    (RFC 9147 §5.8.2) brings it again. The simulator's hybrid seeds (2 to
    6 fragments, up to 30 % loss, forged fragments) all complete with the
    defaults; with nothing held and no ACK, at most 1 in 50 may need more
    transmissions than the client makes (1 of 100 is seen).
- **ACK requests** (`PoolTuning::ack_requests`, off). When a fragment
  past a gap arrives for a streamed hello, the pool can answer with an ACK
  (RFC 9147 §7) of the records taken in order, so that the client resends
  the rest at once (RFC 9147 §7.3) instead of on its timer
  (`Accept::PendingAck`). Bounded: at most one per position, all of them
  within the bytes the hello's datagrams brought, the HelloRetryRequest's
  budget less what they took, and the HelloRetryRequest's record number
  above the ACK's. **Off by default**: OpenSSL 4.1.1 answers an epoch-0
  ACK before a ServerHello with unexpected_message ("dtls1_read_bytes:
  unexpected record", seen with the interop harness:
  `DTLS13_POOL_ACKS=1` on the case `hybrid_middle_fragment_lost`). It
  only helps hellos of three fragments or more anyway. (Known and left:
  the ACK may name a record number twice after a restart, and the reply
  budget does not count datagrams that only duplicated bytes.)
- **ClientHello2** still needs all its bytes (the key share is used, and
  the connection keeps its ClientHello). The pool remembers the addresses
  it sent a HelloRetryRequest to, in a fixed table of 4-way sets of
  keyed 64-bit address hashes and times (16 bytes an address, allocated
  with the pool and counted in its budget; one address per 512 bytes of
  the budget, 4096 by default; 30 s, the cookie's lifetime; the stateless
  path still allocates nothing). It remembers an address only when its
  ClientHello2 is likely to come in fragments: ClientHello1 came in
  fragments, or ClientHello2 will be 1000 bytes or more (ClientHello1, its
  cookie and a requested share). A remembered address's next fragmented
  hello is buffered as in M10, charged to the reserve
  (`PoolTuning::reserved_bytes`, a quarter of the budget), else to the
  rest. An address is remembered *strongly* when the sender paid for it
  (ClientHello1 came in fragments or in a datagram of 1000 bytes or
  more), *weakly* when only ClientHello2 will be long (a short
  ClientHello1 whose HelloRetryRequest asks for a hybrid share); a weak
  entry never pushes a strong one out of its set. A ClientHello2 from an address the pool forgot is streamed; its
  cookie is checked when it is whole: invalid gets illegal_parameter as
  before, valid makes the pool remember the address
  (`DropReason::RetryBuffered`). Under `CookiePolicy::WhenNeeded` every
  hello is buffered (its ClientHello1's share may be used).
  - *Honestly*: the reserve keeps a flood of streamed ClientHello1s from
    pushing ClientHello2s out, but not a forger who targets it: a spoofer
    gets an address remembered with one ClientHello1 of about 900 bytes
    (it gets the HelloRetryRequest, which a spoofer need not read), then
    holds a reserve entry as in M10. Only the cookie proves the address,
    and OpenSSL puts it after the key share. *Cycling the table* so that
    a genuine client's address is forgotten between its HelloRetryRequest
    and its ClientHello2: with 4-way sets of 1024, an entry is pushed out
    once four newer ones land in its set, which 4096 inserts within the
    client's round trip do with probability 57 % (Poisson with mean 4),
    10,000 with 99 %. A *weak* entry is cycled by small spoofed hellos
    (164 bytes that list X25519MLKEM768 and send an X25519 share: about
    5.4 Mbit/s for a second for 57 %); a *strong* one only by hellos of
    1000 bytes or more (about 33 Mbit/s for a second for 57 %, 80 for
    99 %). A forgotten client gets its ClientHello2 answered after one
    retransmission, or not at all while the cycling lasts.
  - A streamed ClientHello2 whose cookie's bytes do not fit the pool
    (the cookie is charged when it appears) keeps going without them; it
    is answered after its retransmission without the cookie being checked
    (its address remembered strongly, as for any fragmented hello).
  - *Upgrading* a running server: the cookies of HelloRetryRequests sent
    before the upgrade for a SHA-384 suite bind ClientHello1 with
    SHA-384; their ClientHello2s get illegal_parameter once (the client
    starts again).
- **Retention.** `PoolConfig::lifetime` is now a keepalive: a hello is
  dropped 5 s after the last fragment that brought new bytes (longer than
  the client's first two retransmission intervals), and at most
  `PoolTuning::max_lifetime` (four times that, 20 s) after its first
  (10 s, as in M10, failed one simulator seed of six fragments at 30 %
  loss). `PoolTuning::stale_after` (2 s from the first fragment) still
  lets any new hello evict an older one under pressure; it is not reset by
  progress, so a trickle does not buy protection.
- **Settings.** Like a SYN backlog: `PoolConfig` has the budget
  (`max_bytes`), `streaming` and `lifetime`; everything else is in
  `PoolConfig::tuning` (`PoolTuning`), whose defaults follow from the
  budget (the reserve, the address table) and the lifetime (the absolute
  lifetime), so most users set the budget only. All plain numbers, flags
  and `Duration`s, for rproxy's configuration (M12). The echo example
  takes `--pool-bytes`, `--pool-streaming on|off` and `--pool-lifetime`.
- **One charge for every streamed hello.** A streamed hello is charged
  the same, whatever it receives, so that a new hello and those in the
  pool are ranked by the same measure (the review found new hellos
  charged for four hash contexts and those in the pool for two after
  their suites were read: a forger needed only 77 % of the genuine first
  fragment). The charge holds the most a hello may hold at once (the
  binding's context, then the prefix or the transcripts' contexts), its
  state and its place in the pool; a cookie and held bytes are charged when they appear (a hello
  whose larger charge does not fit is dropped).
- **What it costs to deny handshakes** (`tests/pool.rs`,
  `what_it_costs_now`; spoofed addresses; forgeries just above what the
  genuine first fragment scores, renewed every 2 s as they go stale; the
  default 2 MiB: 64 KiB of address table, 512 KiB reserved, the rest
  general). Measured at each stage of this change, with the per-hello
  charge and the heap measured by `tests/pool_memory.rs` (glibc's
  statistics, the provider's C allocations included, worst over budgets
  of 0.3 to 2 MiB, one configuration):

  | Stage | Charged per streamed hello | Heap (worst) | ClientHello1: test client MTU 1200 / OpenSSL MTU 1500 | ClientHello2: reserve + general = both |
  |---|---|---|---|---|
  | M10, buffered (1 MiB) | 3528 (OpenSSL's hello) | | about 2 / 2 Mbit/s | (the same pool) about 2 Mbit/s |
  | First version of this change | 2061 (new hellos ranked at 2701) | 1.9 KB | 2.8 / about 3.4 Mbit/s (the review's probe) | |
  | Review fixes, cheap reductions (binding SHA-256, one box for the transcripts, ACK and held state on first use, the address hashed once, the cookie charged when it appears), one charge | 2312 | 1.7 KB | 3.10 / 3.84 Mbit/s | 0.77 + 2.08 = 2.85 Mbit/s |
  | The charge measured again | 1864 | 1.71 KB | 3.85 / 4.76 Mbit/s | 0.77 + 2.10 = 2.86 Mbit/s |
  | The prefix (up to the client's suites, 256 bytes at most) kept until the suites say which hash `Hash(ClientHello1)` needs: no second transcript context with one configuration | 1696 | 1.55 KB | 4.23 / 5.23 Mbit/s | 0.77 + 2.11 = 2.87 Mbit/s |
  | Ranges of 8 bytes (16-bit offsets and lengths, 32 bits of the keyed hash) | 1600 | 1.45 KB | 4.49 / 5.55 Mbit/s | 0.77 + 2.11 = 2.88 Mbit/s |
  | `ENTRY_OVERHEAD` measured again for the lighter bookkeeping (1536, was 2048; 1.4 KB measured for the costliest buffered hello) | 1600 | 1.45 KB | 4.49 / 5.55 Mbit/s | 1.04 + 2.46 = 3.50 Mbit/s |
  | The streamed charge with room for every feature set (without `mlkem` the measured heap is 1.60 KB) | 1728 | 1.60 KB | 4.16 / 5.14 Mbit/s | 1.04 + 2.45 = 3.49 Mbit/s |

  The OpenSSL column is computed from the same number of hellos with
  OpenSSL's 1447-byte first fragment. *ClientHello2 is still the cheapest
  way to deny new handshakes at the defaults* (3.5 Mbit/s, against about
  2 for M10's 1 MiB pool): its forgeries in the reserve are buffered as in
  M10 (the genuine first fragment is 0.39 of what it is charged, so a
  forgery is a claim of about 1000 bytes sent but one), and those in the
  general part need only 0.39 of a streamed hello's charge. Per MiB of
  pool the ClientHello1 route costs 2.8 to 3.4 Mbit/s against 2 for M10;
  the ClientHello2 route about 1.75. Streaming ClientHello2 into the
  connection (which today keeps the hello's bytes) would lift it; left for
  later.
- **Not done, with estimates.** The review proposed more reductions of
  the per-hello state; measured, what is left is mostly the two hash
  contexts (about 400 bytes with aws-lc-rs, which allocates the state in
  C), the parser's fields (about 450) and the bookkeeping (about 450):
  - a keyed PRF for the binding instead of SHA-256 (about 200 bytes
    less): not clean, the provider has no incremental keyed hash, and
    SipHash from `std` would bypass the provider;
  - a slab for the entries instead of a map of boxes (about 20 to 40
    bytes), the entry's header in its body's allocation (24 to 40), and
    the address's hellos inline (nothing at the worst fill of the map):
    together under 6 %, not worth the larger change now.
- Floods of short claims, of one-byte claims of 8 KiB, of nearly complete
  256-byte hellos and the ladder of claims of M10 leave a genuine streamed
  hello in place
  (`a_flood_of_streamed_claims_between_the_fragments_of_a_hello`); a
  spoofed flood does not take the reserve
  (`a_spoofed_flood_does_not_take_the_reserve`); the review's probes are
  `a_planted_head_does_not_poison_a_streamed_hello`,
  `a_planted_fragment_does_not_poison_a_streamed_hello` and
  `long_name_lists_are_answered_after_the_retransmission`.

---

## 8. Library hygiene

- **Publishing.** One crate, `dtls13`, is published (§3.1; decided on
  2026-12-13, §11), from 0.1.0. `dtls13-sim`, `interop/` and `fuzz/` are never
  published. 0.1.0 was published by hand; later versions are published by
  `.github/workflows/release.yml` on a version tag, with crates.io Trusted
  Publishing (GitHub's OIDC token exchanged for a short-lived crates.io
  token; the environment `crates-io`). The steps are in CONTRIBUTING.md.
- **Semver.** 0.x until the server and client APIs have been used by rproxy and
  one other user. In 0.x, a breaking change bumps the minor version and
  anything else bumps the patch. With one published crate there is one
  version (Q3, lockstep between crates, is moot since M14). After 1.0, normal semver; `#[non_exhaustive]` on public enums and
  config structs keeps additions non-breaking.
- **MSRV: Rust 1.88** (`rust-version` in the workspace, edition 2024). Edition
  2024 and rustls-webpki 0.103 need 1.85; 1.88 adds let-chains, which keep the
  parsers flat (Q5).
  Tested by the `msrv` CI job (library code; dev-dependencies such as proptest
  may need newer). Raising the MSRV is a minor-version change, done only to a
  release that is at least six months old, and noted in the changelog.
  Resolver 3 keeps `Cargo.lock` on dependency versions that support the MSRV.
- **No toolchain pin.** There is no `rust-toolchain.toml`: a library should
  build with any stable compiler at or above its MSRV, and CI tests both ends
  (latest stable for fmt, clippy, test and doc; the MSRV for `msrv`). The cost
  is that a new stable clippy can fail CI on unchanged code; those lints are
  fixed when they appear.
- **Lints.** `#![forbid(unsafe_code)]` in every crate and module (no exception is
  expected; the provider crate's FFI lives inside aws-lc-rs).
  `#![deny(missing_docs)]` for public items. Clippy with `-D warnings` in CI.
- **docs.rs.** `[package.metadata.docs.rs] all-features = true`,
  `rustdoc-args = ["--cfg", "docsrs"]`, and `doc(cfg(...))` on feature-gated
  items so docs.rs shows which feature enables what.
- **Errors** implement `std::error::Error`, `Display`, `Debug`, `Send`, `Sync`
  (§3.4).
- **No runtime dependencies** in the core: no tokio, no async, no logging
  crate. An optional `dtls13-tokio` adapter may come later as its own crate.
- **No rproxy types** anywhere. rproxy is a user like any other.
- **Examples** under `crates/dtls13/examples/`: `echo_server.rs` (std
  `UdpSocket` loop), later `echo_client.rs`.
- **Changelog.** The published crate has a `CHANGELOG.md`
  (`crates/dtls13/CHANGELOG.md`; the changelogs of the former crates were
  merged into it in M14) in the Keep a
  Changelog format, with an "Unreleased" section updated in the same pull
  request as the change (added, changed, fixed, security). Releases move
  "Unreleased" under the version and date.

---

## 9. Test plan

The owner allows thick test coverage. The plan below is deliberately broad.

### 9.1 Per module (per crate until M14)

**dtls13-codec**

- Unit tests for every structure against hand-written byte strings taken from
  the RFC figures (e.g. RFC 9147 Figure 4 header variants, RFC 8448 message
  bytes).
- proptest: `decode(encode(x)) == x` for every type with an `Arbitrary`
  implementation; `encode(decode(b)) == b` for every `b` that decodes
  (canonical encoding); decoding never panics on arbitrary bytes; decoding a
  truncated valid message always fails with `Truncated`; extensions in any
  order decode the same; duplicate extensions always fail.
- Every length field: the minimum, maximum, maximum + 1, and lengths that
  overrun the enclosing structure.
- GREASE values (RFC 8701) in every list round-trip and are ignored by the
  consumers.
- Demultiplexing table (RFC 9147 §4.1): every first-byte value 0 to 255 maps to
  the documented outcome.
- Unified header: all 8 combinations of C, S, L with epoch bits.

**dtls13-crypto**

- The provider passes a conformance suite run against any `CryptoProvider`
  (so a future ring or RustCrypto provider runs the same tests): AEAD
  round-trip and tamper detection (every bit of tag, ciphertext and AAD),
  HKDF against RFC 5869 Appendix A vectors, HMAC against RFC 4231 vectors,
  signatures sign-then-verify plus known-answer verification for ECDSA (P-256,
  P-384) and Ed25519 (RFC 8032 §7.1 vectors), the record number mask against
  RFC 9001 Appendix A.2, A.3 and A.5 header protection samples (same construction).
- ML-KEM and hybrid: share and ciphertext lengths; the X25519MLKEM768 order
  (ML-KEM first) checked with a deterministic fake provider; encapsulation key
  check failure (modulus-violating key) gives `InvalidPublicKey`; X25519
  all-zero output (low-order points) gives `InvalidPublicKey`; client and server
  halves agree for 1000 random runs.

**dtls13-record**

- Seal/open round-trip per suite and per version; any single bit flip in
  header, ciphertext or tag fails; wrong epoch keys fail; records shorter than
  16 bytes of ciphertext are rejected (RFC 9147 §4.2.3).
- Sequence number reconstruction (RFC 9147 §4.2.2): proptest that for any true
  sequence number within half the wire range of the expected one, the
  reconstruction is exact, for 8- and 16-bit wire widths, including around wrap
  points of the wire field.
- Replay window, proptest with a model: feed any sequence (with duplicates,
  reordering, jumps far ahead) and compare with a `HashSet` model restricted to
  the window. Invariants: never accept twice; never accept left of the window;
  the right edge is monotonic; state is independent of the order of in-window
  arrivals.
- AEAD limits: counters with the limit set low in tests; `needs_key_update`
  fires; reaching the failure limit closes.
- Epoch and sequence exhaustion: set counters near 2^48 / 2^64 and check the
  refusal.
- As done in M5 (and after its review: the reviewer's probes are
  `tests/regressions.rs`, among them 71,990,528 sequence reconstruction
  cases against a second independent oracle): RFC 8448 §3 (every protected TLS 1.3 record sealed and
  opened through the crate's inner-plaintext code, with the TLS header as
  additional data); the recorded dimpl 0.9.0 handshakes of `dtls13-keys`
  (all six suites) opened record by record through the layers with keys
  from `dtls13-keys`, the application data compared, and every DTLS 1.3
  record (and every DTLS 1.2 ChaCha20-Poly1305 record) resealed byte for
  byte; the wire format recomputed by hand (header bits, mask, additional
  data, explicit nonce); every single-bit flip refused; the replay window
  against a set model; sequence number reconstruction against a
  brute-force oracle, across the 8- and 16-bit wraps and near `2^64`;
  epoch reconstruction; duplicates, reordering and forgeries through the
  layers; a deterministic simulation (loss, duplication, reordering,
  forgeries, very late copies, KeyUpdates and grace periods) over about
  18,000 records; the negative cases of §9.4 for records. Details in
  `crates/dtls13/tests/record/README.md`.

**dtls13-fragment**

- proptest reassembly: split a random message into random fragments (with
  overlaps and duplicates), shuffle, feed, and compare the popped message with
  the original. Variants: missing fragments never produce a message; fragments
  for several messages interleaved come out in `message_seq` order; conflicting
  overlap bytes produce `ConflictingBytes`; buffered bytes never exceed the
  limit whatever the input.
- Fragmenter: every fragment fits `max_fragment`; fragments cover the message
  exactly once with no overlap (RFC 9147 §5.5 for senders).
- Flight and ACK: proptest over random ACK subsets that a fully acknowledged
  flight is never retransmitted and an unacknowledged fragment always is.
- Timer: the doubling schedule, cap, RTT update and idle reset (RFC 9147
  §5.8.2), with simulated `Instant`s.
- As done in M6: the rules of RFC 9147 §5.2, §5.5, §5.8 and §7 one test
  each, quoting the sentence; reassembly in any order with duplicates and
  overlaps, missing fragments, interleaved messages, conflicting bytes and
  the memory bounds as property tests; the Fragmenter's exact cover;
  random ACK subsets (acknowledged bytes never resent, unacknowledged ones
  always; "acknowledged" means named in an ACK while the flight still
  remembers the record, since past `max_tracked_fragments` an ACK for a
  forgotten record has no effect, §3.8); the timer schedule, cap, RTT,
  idle reset and the peer-resend rate limit on simulated time; the
  unprotected handshake messages of the dimpl 0.9.0 captures of
  `dtls13-codec` reassembled, refragmented, shuffled and reassembled
  again; and a seeded two-party simulation (1000
  seeds; loss up to 40 %, duplication, reordering, a changing path MTU,
  and forged unprotected fragments in half the seeds) in which every
  recovery path (timeout, partial ACK, the peer's retransmission, the
  repeated final ACK) is taken. After the review: the forged-first-
  fragment probe and the other unprotected-fragment rules as regression
  tests, a property test mixing forged unprotected fragments into
  genuine protected ones, DTLS 1.2 flights sent whole, RTT samples for
  flights over the cap. Details in `crates/dtls13/tests/fragment/README.md`.

**dtls13-cookie**

- Valid cookie accepted within its lifetime and the previous key period;
  refused when: expired, from the future beyond skew, two periods old, any byte
  changed (exhaustive single-byte flips), truncated, extended, a different
  address (IP or port), a different version, a different bound context.
- Determinism: two `CookieKeys` with the same master secret accept each other's
  cookies; different masters do not.
- 1.2 cookie length <= 255 and 1.3 cookie length <= 2^16 - 1 for all payloads.
- Timing: the tag comparison goes through `ct_eq` (checked by a test provider
  that records calls).

**dtls13-keys**

- RFC 8448 §3 (simple 1-RTT), §5 (HelloRetryRequest) and §6 (client
  authentication): every intermediate secret, key, IV and Finished value with
  the `"tls13 "` prefix. The `message_hash` construction is checked by §5. (The
  signatures in RFC 8448 are RSA; the key schedule values do not depend on
  them.)
- DTLS 1.3 values with the `"dtls13"` prefix: there are **no published DTLS 1.3
  test vectors** (no RFC; no draft found on datatracker on 2026-12-09). We derive
  them three ways and require agreement: (1) our implementation, (2) a short
  independent script on top of a different HKDF implementation (Python's
  `hmac`/`hashlib`), (3) recorded OpenSSL 4.1 handshakes: run `openssl
  s_server -dtls1_3` and `s_client -dtls1_3` with `-keylogfile`, capture the
  datagrams with the interop harness relay, and check that our code decrypts
  every record (including record number decryption with `sn_key`) and verifies
  both Finished messages from the logged secrets. The captures are committed
  as fixtures.
- DTLS 1.2 PRF and extended master secret: no RFC vectors exist for the TLS 1.2
  PRF; we cross-check against OpenSSL's `openssl kdf TLS1-PRF` (OpenSSL 3 and
  later) and against recorded OpenSSL DTLS 1.2 handshakes with keylog files,
  as above.
- As done in M4: RFC 8448 §3 and §5 (every Expand-Label step recomputed
  from its printed `HkdfLabel`, both handshakes through the API, every
  protected record of the traces sealed and compared); the DTLS 1.3
  schedule against an independent Python derivation (`hmac`/`hashlib`,
  self-checked against RFC 8448) and against recorded **dimpl 0.9.0**
  handshakes in place of OpenSSL 4.1 (not available yet): from the logged
  ECDHE secret alone the crate decrypts every protected record of three
  DTLS 1.3 handshakes (one per suite, with a cookie HelloRetryRequest and
  KeyUpdates up to epoch 6) and three DTLS 1.2 handshakes, verifies every
  Finished and reproduces dimpl's DTLS-SRTP keying material; the TLS 1.2
  PRF against the Birr-Pixton vectors (IETF TLS list, 2009), and EMS, key
  block, Finished and exporters against Python and `openssl kdf
  TLS1-PRF`. The OpenSSL 4.1 handshakes came in M9 as the replayed
  recordings of `dtls13-handshake` (§9.5). Details in
  `crates/dtls13/tests/keys/vectors/README.md`.
- Transcript: DTLS 1.3 transcript equals the TLS 1.3 transcript of the same
  messages (headers stripped); DTLS 1.2 transcript includes the DTLS fields as
  if unfragmented (RFC 6347 §4.2.6), whatever the actual fragmentation.

**dtls13-cert**

- webpki verifier with generated chains (rcgen as a dev-dependency): valid
  chain; unknown issuer; expired; not yet valid; wrong key usage; revoked by
  CRL; CertificateVerify with every supported scheme and with mismatching
  scheme/key; an Ed25519 client certificate in 1.2.
- Alert mapping for every `CertError`.

**dtls13-handshake**

- Happy paths, in memory (two state machines wired back to back through the
  simulator): 1.3 with each suite x each group x each server key type; with
  and without client certificates; with SNI and ALPN; with a cookie HRR, with a
  key-share HRR, with both in one HRR; 1.2 with each suite and key type; a
  dual-version client against 1.2-only and 1.3-only servers.
- Stateless acceptor: no allocation before a valid cookie (test with a counting
  allocator: the `Reply` path does not allocate); reply size < request size on
  every pre-validation path; a cookie from address A presented from address B
  is refused; a valid ClientHello2 creates exactly one connection.
- State-machine negative tests, one per rule: unexpected message types in every
  state; Finished with one wrong bit; CertificateVerify over the wrong
  transcript; ClientHello2 that changes fields other than allowed after HRR
  (RFC 8446 §4.1.2); a second HRR situation; legacy_cookie non-empty in 1.3;
  compression method other than null; no common suite, group, version or
  signature scheme (each with the right alert); missing mandatory extensions
  (RFC 8446 §9.2); KeyUpdate before the handshake finishes; application data
  in epoch 0; records of epoch 1 after epoch 3 is in use (early data is not
  accepted); renegotiation attempts in 1.2; 1.2 without EMS when required;
  downgrade sentinel set exactly when 1.2 is chosen with 1.3 enabled.
- Memory: drive hostile inputs (max-size fragments for far-ahead messages,
  endless distinct fragments, maximum client certificate chains) and assert
  `memory_usage()` never exceeds the configured limit; the counting allocator
  confirms it.
- Every test that involves timing runs on simulated time only.

### 9.2 Deterministic network simulator (`dtls13-sim`)

A single-threaded event queue with a seeded PRNG, simulated `Instant`s
(a fixed base plus a simulated offset) and a fake `TimeProvider`. It carries
datagrams between any number of client and server state machines and applies,
per link and direction: loss (probability or explicit drop lists), duplication,
reordering (random delay jitter), fixed delay, MTU limits, and corruption. It
records a trace that can be replayed from the seed.

Uses:

- Handshakes complete under 10%, 30% and 50% loss within the expected number of
  timer periods; fail with `HandshakeTimeout` when every datagram of a flight
  is dropped past the retransmission limit.
- Retransmission behaviour matches RFC 9147 §5.8 and §7: no retransmission of
  acknowledged fragments; ACK loss leads to retransmission; the RFC 9147 §6
  example (Figure 12) reproduced as a scripted scenario.
- Specifically: the client acknowledging part of the server's first flight
  before sending its own (the situation of OpenSSL issue #33242, a known issue
  in OpenSSL 4.1.0).
- KeyUpdate with lost ACKs and reordered records around the epoch change.
- Thousands of seeds per CI run (a fixed set for reproducibility plus a rotating
  set in a nightly job). A failing seed is printed and becomes a regression
  test.
- As done in M8: 1000 fixed seeds per run of `dtls13-handshake`'s
  `simulation.rs` (`SIM_SEEDS` raises it; 10,000 passed locally): loss up
  to 50 %, duplication, jitter, three MTUs, a path MTU that changes, and
  forged unprotected datagrams in half the seeds, each run ending in a
  complete handshake and an echo; Figure 12, the partial ACK of the first
  flight, a flight that never arrives (HandshakeTimeout) and eight clients
  at once as scripted runs; 200 more seeds (2,000 passed locally) of
  KeyUpdates in both directions to epoch 8 under loss up to 30 %,
  duplication and jitter, half of them with a client certificate. The
  nightly rotating set is not set up yet (no nightly workflow exists).

- As done in M11: `simulation12.rs`, 500 seeds (`SIM_DTLS12_SEEDS`;
  10,000 passed locally) of DTLS 1.2 handshakes and an echo with the
  same loss, duplication, jitter, MTUs and path MTU changes, each of the
  three groups, half with a client certificate, and in half the seeds
  forged unprotected records that mimic every message the client sends
  before its Finished (fragments of Certificate, ClientKeyExchange,
  CertificateVerify and Finished at its message_seq values, complete or
  not, ChangeCipherSpec, alerts) and garbage in epoch 1: every run
  completes. The first runs found two faults of the test client (it
  stopped resending ClientHello2 at the first fragment of flight 4, and
  answered a duplicated HelloVerifyRequest with a new message_seq) and
  one of the server: a forged message taken first stopped the timer of
  flight 4 for good; the timer now runs again when the flight restarts.

- As done in M10: 300 more seeds (`SIM_HYBRID_SEEDS`; 5,000 passed
  locally) with an X25519MLKEM768 client (OpenSSL's default shares), whose
  ClientHellos come in two to six fragments, with forged ClientHello
  fragments among the forgeries; 50 % loss only at the 1200-byte MTU (two
  fragments: a hello in k fragments arrives whole with probability
  (1 - loss)^k per transmission).

- As done in M13: `client_simulation.rs`, 300 seeds (`SIM_CLIENT_SEEDS`;
  10,000 run locally, 4 or 5 fail (runs differ: the client draws real random), all DTLS 1.3, all of the residual risk of §3.12 "As
  implemented (M13)"): the library's client against the library's server
  with the losses, duplication, jitter, MTUs and path MTU changes above,
  hybrid and classical hellos, KeyUpdates both ways in a third of the
  seeds, and forgeries both ways in half of them, among them ServerHellos
  and HelloRetryRequests of the forger's own, whole or in pieces; half
  the forging seeds with the adaptive forger (added after the review of
  the M13 pull request), and half of them with a steady trickle of
  ServerHello pieces of new lengths (after the re-review). A third of
  the seeds have a DTLS 1.2-only server, whose forger also sends
  HelloVerifyRequests, DTLS 1.2 ServerHellos and pieces of the rest of
  flight 4 (§3.12 "As implemented (M13): the DTLS 1.2 client").

### 9.3 Fuzzing (cargo-fuzz)

Targets, each with a seed corpus from the unit tests and the recorded interop
captures:

| Target | Input |
|---|---|
| `codec_records` | A datagram into `records()` and each record body into the matching decoder |
| `codec_client_hello` | A ClientHello body (with extension walking) |
| `codec_handshake` | Any handshake message body by type byte |
| `codec_roundtrip` | Decode, re-encode, compare (canonical form) |
| `record_open` | Datagrams into a `RecordLayer` with fixed keys, and (M5 review) sessions of datagrams and key events (installs, retirements, integrity-limit drops, the end of the layer) with the epoch invariants checked after each step; anything accepted must be in the table of what the sealer made (M5) |
| `record_roundtrip` | Sealed records delivered in any order with duplicates: each opens once, to what was sealed (M5) |
| `replay_window` | A sequence of u64 operations, checked against the model |
| `fragment_reassembly` | A sequence of fragments into a `Reassembler` with small limits; checks the memory bound; honest protected fragments (any order, duplicates, overlaps) mixed with forged unprotected ones must give the original messages in order; an unprotected fragment is never fatal (M6) |
| `fragment_flight` | Pushes, transmissions with chosen record sizes and ACKs of chosen records on a `Flight`, against a model of the acknowledged bytes: nothing acknowledged is sent again, the record cap holds (M6) |
| `cookie_verify` | Arbitrary cookies and addresses into `verify` (must never accept); genuine cookies under arbitrary masks, addresses, ages and rotations, accepted exactly when untouched, from their address, fresh and under a held key (M7) |
| `acceptor` | Datagrams into `Acceptor::accept` (checks no allocation outside the pool, reply size). M8: arbitrary bytes and masked genuine ClientHello1 and ClientHello2 of the test client; replies within three times the datagram and one unprotected record; no connection without a valid cookie (the allocation check is the counting-allocator test) |
| `acceptor_pool` | M10: sequences of ClientHello fragments (pieces of the test client's genuine hybrid ClientHello1 and ClientHello2 cut anywhere, arbitrary fragments, arbitrary records after a ClientHello header) from four addresses with time passing, into a small pool: the byte bound and the per-address count after every step, the replies to an address within three times all it sent, one unprotected record each, a connection only for the genuine address, an empty pool after the lifetime |
| `server_handshake` | A structured sequence of datagrams and timer events into a `ServerConnection`, starting from a valid validated ClientHello, with the client side's keys known so the fuzzer can produce encrypted records. M8: the test client's genuine, replayed and masked datagrams, protected records of any handshake payload and content type, arbitrary bytes, KeyUpdates on either side, time and application data; datagrams within the MTU, memory bounded, an alert sent at most once |
| `server12_handshake` | M11: the same for a DTLS 1.2 connection, from a genuine validated ClientHello2 of the DTLS 1.2 test client: its genuine flights, forged unprotected records of every kind (handshake fragments of any type, message_seq, length and offset; ChangeCipherSpec; alerts), the genuine flights with chosen fragments withheld (lost, or replayed later), changed and replayed datagrams, protected records of any content type, application data and time; half the runs with a client certificate. Also checked: a failure only ever follows a protected record the fuzzer made, the passing of time or a client that failed itself (nothing unprotected ends the connection, review of PR #17). 1,000,000 runs locally (without ASan) |
| `client_handshake` | M13: a `ClientConnection` against the library's server, from the start: the server's genuine datagrams delivered, lost, replayed or changed, forged unprotected records of every kind (ServerHello and HelloRetryRequest pieces with the fuzzer's bytes at message_seq 0 and 1, fragments of any type, alerts, ACKs), arbitrary datagrams, data, KeyUpdates on both sides, close and time. Checked: datagrams within the MTU, memory bounded, and the client fails only when time passes or after the server failed (nothing unprotected ends it); nothing is taken after a failure. With the input prefix `12` the server has DTLS 1.2 only (the client's DTLS 1.2 path; forged fragments may then be any message of flight 4 up to message_seq 5, and a changed genuine flight may end the handshake with a certificate error, a flight whose ServerKeyExchange verifies not being a blind forgery). 2.5 million runs locally for DTLS 1.3, then 1 million with the DTLS 1.2 seeds (without ASan), no failure |
| `cert_parse` | Arbitrary bytes into dtls13-cert's DER reader and, as a one-certificate chain, into `CertifiedKey::new` with a fixed key: what is read lies inside the input, only the key's own certificate is accepted (M7) |
| `cert_verify` | Arbitrary client chains and CertificateVerify signatures into `WebPkiClientVerifier` with the test PKI: only the valid fixtures are accepted, a signature only under a scheme that fits the key (M7) |

CI runs each target for a short time on every pull request (a few minutes in
total) and longer in a weekly job; crashes become regression tests. Fuzzing
needs a nightly toolchain (cargo-fuzz), which is separate from the MSRV.

**As implemented (M14).** `.github/workflows/fuzz.yml` builds all targets
once (ASan and debug assertions) and runs each for 90 seconds in a matrix on
every pull request and push to main; `fuzz-long.yml` runs each for an hour
weekly (up to about 5.5 hours on demand), at most 4 targets at once so that
the account's 20 concurrent jobs stay mostly free for other CI, and keeps the minimised corpus of
each target in the Actions cache, which the short run reads. A crash, leak,
timeout or out-of-memory fails the job and uploads the input as an
artifact. The commands are in `.github/scripts/fuzz.sh`.

### 9.4 Negative tests (summary)

Covered above, listed here for review: malformed records (every length field,
every truncation), wrong epochs (old, future, unknown), cookie forgery (bit
flips, other addresses, replays after expiry, other versions), oversized
fragments and messages (each limit, at and past the boundary), reordering, loss,
duplication (simulator), and alerts in every state (received fatal alerts end
the connection; close_notify handling; unknown alert values; alerts in the
wrong epoch).

### 9.5 Interoperability matrix in CI

**OpenSSL and DTLS 1.3, checked on 2026-12-09:**

- DTLS 1.3 support was added in **OpenSSL 4.1.0** (released 2026-10-23; 4.1.1
  on 2026-12-01). `openssl s_server` and `s_client` have `-dtls1_3` (checked in
  `apps/s_server.c` and `apps/s_client.c` at tag `openssl-4.1.1`). OpenSSL 4.1
  also added DTLS to the listener API with HelloRetryRequest cookie
  validation. Earlier releases (3.x, 4.0) have no DTLS 1.3.
- No distribution package has 4.1 yet: Alpine edge, 3.23 and 3.22 ship 3.5.10;
  the newest Ubuntu series in Launchpad ship 4.0.3; Debian unstable has 4.0.4.
- OpenSSL 4.1.0 lists known DTLS 1.3 issues: KeyUpdate dropping other pending
  post-handshake retransmissions (issue #32878) and servers aborting with
  unexpected_message when a client ACKs part of the server's first flight
  (issue #33242). Our tests should not depend on those paths against OpenSSL
  until fixed.
- **Plan:** an `interop` workflow builds OpenSSL 4.1.x from the release tarball
  (pinned version and SHA-256), caches the build, and runs it as a peer. DTLS
  1.2 tests use the same build (and can also use the distribution's 3.x).

| Peer | Versions | Roles | How |
|---|---|---|---|
| OpenSSL 4.1.x `s_client` / `s_server` | 1.3, 1.2 | our server vs their client; later our client vs their server | built from source in CI; keylog captures double as test vectors (§9.1) |
| OpenSSL 3.5 / 4.0 (distribution) | 1.2 (and X25519MLKEM768 in TLS only) | as above | distribution package |
| dimpl 0.9 | 1.3 (and 1.2) | both | Rust harness in `interop/` (a separate workspace: dimpl's MSRV is 1.89, above ours) |
| webrtc-rs `dtls` 0.17 / `rtc-dtls` 0.21 | 1.2 | both | Rust harness in `interop/` |
| wolfSSL 5.9.4 example client/server | 1.3, 1.2 | both | built from the release tarball with DTLS 1.3 enabled, configure flags taken from `./configure --help`; **run only, the source is never read** (GPL). Done in M14 (below) |
| pion/dtls v4.0.3 | 1.3, 1.2 | both | Go program in `interop/pion/`. Done in M14 (below) |

Each pair runs: the handshake per suite and group the peer supports, client
certificates on and off, cookie exchange, application data echo both ways,
KeyUpdate (1.3), close_notify, and runs through the simulator relay with loss
and reordering. X25519MLKEM768 over DTLS 1.3 is tested against OpenSSL 4.1
(OpenSSL supports the group in TLS since 3.5; DTLS use to verify) and wolfSSL
(to verify).

The interop jobs are not required checks at first (they depend on external
builds); they become required once stable.

**As done in M9 (OpenSSL 4.1.1, our server against its client).** The
workflow `.github/workflows/interop.yml` (job `openssl`, not required)
builds OpenSSL 4.1.1 from `openssl-4.1.1.tar.gz` of the GitHub release
(SHA-256 `cb6a1080...db8fc62`, the same on openssl.org; `no-shared`,
`build_programs` only, cached), then:

- `dtls13-handshake`'s `tests/openssl.rs`: 22 cases, each `openssl
  s_client -dtls1_3` against the server over UDP on the loopback with an
  echo: OpenSSL's defaults; X25519, secp256r1, secp384r1; ECDSA P-256,
  P-384 and Ed25519 server keys; the three suites; a HelloRetryRequest
  asking for another group (every case but one goes through the cookie
  HelloRetryRequest); `CookiePolicy::WhenNeeded` with a large and a small
  hello, and a 482-byte hello whose ServerHello datagram is lost;
  client certificates (P-256 and Ed25519 mandatory, optional and
  not sent); a KeyUpdate of the server (update_requested) and of the
  client (`{keyup:req}` in s_client's advanced command mode); MTUs of 200
  (server) and 400 (client) bytes; chosen lost datagrams (the server's
  whole first flight, its datagram with the ServerHello alone, the
  client's final flight, the server's final ACK with the ticket, the
  server's KeyUpdate) and random loss of one datagram in five both ways
  (a small loss "proxy" inside the test). All 22 pass. s_client has no
  option to send record_size_limit, so that path is covered by the unit
  tests only. Each case
  checks the negotiated suite and group, the HelloRetryRequest, the
  client certificate and the KeyUpdates, and replays its own recording.
- the echo example with each server key type and three clients at once.

**Recorded-handshake vectors.** Each live case writes a recording of the
server side (every call on the acceptor and the connection with its time,
every datagram out, the data and events); the 22 recordings are in
`crates/dtls13/tests/handshake/vectors/openssl/` and `tests/recorded.rs`
replays them on every `cargo test`, comparing every datagram the server
sends byte for byte. The server is made deterministic by the test harness,
not by the library: a test provider with fixed ECDHE server keys and a
counter for randomness, the recorded ECDSA signatures returned in order
(each verified over what the replayed server signs), a fixed cookie
secret and wall clock, and the recorded times. OpenSSL's side needs
nothing: its datagrams are in the file. So the vectors check the whole
server (codec, key schedule, record layer, fragments, ACKs, timers)
against what OpenSSL accepted, and a deliberate change of the server's
output means recording again (the workflow uploads fresh recordings as
the artifact `openssl-recordings`). The keylog-based check of
`dtls13-keys` (§9.1) is covered by this: OpenSSL verified our Finished
and CertificateVerify and decrypted our records in every recording.

**Found.**

- Our bug: `CookiePolicy::WhenNeeded` stalled with OpenSSL (§3.13, "As
  implemented (M9)"); fixed (two transmissions of the flight within the
  budget, the bound computed before signing and counting the
  record_size_limit), with regression tests in `acceptor.rs` and the cases
  `no_cookie`, `no_cookie_small_hello` and `no_cookie_once_not_twice`.
- OpenSSL 4.1.1 offers X25519MLKEM768 in DTLS 1.3 by default (first in
  supported_groups, with a share, and a second share for X25519); its
  default ClientHello is 1480 bytes, so on a path with a 1500-byte MTU it
  would be fragmented, which the acceptor drops until the pool of M10.
- OpenSSL 4.1.1's client stops sending application data in two
  situations, both reproduced between OpenSSL's own s_server and s_client
  with a dropping UDP proxy:
  1. When its ACK of the server's KeyUpdate is lost, it receives the
     server's retransmitted KeyUpdate, acknowledges it and completes its
     own KeyUpdate, and then never sends the next application data.
     Not ours, and the empty NewSessionTicket does not help; kept out of
     the matrix (`lost_key_update` drops the server's KeyUpdate instead).
  2. When the server's datagram with the ServerHello is lost but a later
     datagram of its flight (with the Finished) arrives, the client
     completes the flight from the retransmission, sends its Finished,
     and after the server's ACK never gets to "negotiation finished" nor
     sends application data. Reproduced between OpenSSL's own s_server
     and s_client (the review of the M9 pull request; checked again
     here): `s_server -dtls1_3 -mtu 600 -num_tickets 0`, the server's
     first datagram after the HelloRetryRequest dropped, the client's
     data typed after the handshake. With s_server's default two
     NewSessionTickets the same run completes. Filed as
     openssl/openssl#34329; the OpenSSL maintainer's analysis
     (2026-12-11) puts the cause in how s_client's blocking I/O meets the
     record layer, not in the server's retransmissions, either state
     machine, or how the flight is packed (our earlier readings: the
     write transition short of `TLS_ST_OK`, the flight's packing). The
     timeout that retransmits ClientHello2 makes s_client's first
     `SSL_write()` return early; `select()` then reports the socket
     readable, and the `SSL_read()` that follows completes the handshake
     when the server's ACK arrives. `dtls1_read_bytes()`
     (ssl/record/rec_layer_d1.c) then goes straight on to read
     application data, although s_client clears `SSL_MODE_AUTO_RETRY`;
     the socket is blocking and no retransmission timer is left, so
     `recvfrom()` waits for good and standard input is never read again.
     `s_client -nbio` completes the same run, and so does a
     NewSessionTicket after the ACK: that post-handshake path already
     returns `SSL_ERROR_WANT_READ` to the caller when `SSL_MODE_AUTO_RETRY`
     is off and nothing else is pending. So it affects applications on a
     blocking socket without `SSL_MODE_AUTO_RETRY` (s_client among them)
     against a server that sends no NewSessionTicket, as ours did; hence
     the empty NewSessionTicket (§3.13, "As implemented (M9)"), which
     makes OpenSSL return to its caller, and with which the cases
     `lost_server_hello` and `no_cookie_once_not_twice` complete (and
     stall without it). The maintainer posted a candidate patch (return
     to the caller in that case too) but has not decided whether to
     change OpenSSL.
  Issue 1 is filed as openssl/openssl#34328, issue 2 as #34329. OpenSSL
  issues #32891 and #33715 are close but not the same.

**As done in M10 (X25519MLKEM768).** Nine more cases, 31 in all, every
one passing against OpenSSL 4.1.1 and replayed from its recording (the
replay returns the recorded ML-KEM encapsulations, `tests/vectors/openssl/README.md`):
OpenSSL's defaults now negotiate X25519MLKEM768 (`defaults`, recorded
again); on a 1500-byte path (`s_client -mtu 1500`) its ClientHellos come
in two fragments each, which the pool reassembles, with the server's MTU
1472 or 1200 (`hybrid_mtu1500`, `hybrid_mtu1500_server_1200`), with the
first fragment of ClientHello1 and the second of ClientHello2 lost (the
pool joins a fragment of the first transmission with one of the resend,
`hybrid_lost_fragments`) and with random loss (`hybrid_loss`); the hybrid
group alone (`hybrid_only`); a HelloRetryRequest that asks for it
(`hrr_to_hybrid`, ClientHello2 fragmented) and one that asks a hybrid-only
client for P-256 (`hrr_from_hybrid`); `CookiePolicy::WhenNeeded` with the
hybrid group, which takes the cookie exchange (`no_cookie_hybrid`; the
M9 case `no_cookie` keeps its classical groups). The echo example serves
three `s_client -mtu 1500` at once with X25519MLKEM768. No new OpenSSL
issue was found; nothing of ours failed against OpenSSL. Found in the
simulator and fixed before the interop runs: the pool's first eviction
rule (above, §7 "As implemented (M10)") and its 2 s lifetime.

**As done in M11 (OpenSSL 4.1.1, DTLS 1.2).** Sixteen more cases, 47 in
all, every one passing against `s_client -dtls1_2` (or `-dtls`) and
replayed from its recording (the deterministic provider's ECDHE groups
now also give the server's DTLS 1.2 key pair from their fixed keys):
OpenSSL's DTLS 1.2 defaults (ECDHE-ECDSA-AES128-GCM-SHA256 by the
server's preference, X25519, the HelloVerifyRequest, extended master
secret, the downgrade sentinel); P-256 and P-384 groups; ECDSA P-384 and
Ed25519 server keys; AES-256-GCM and ChaCha20-Poly1305; OpenSSL with any
version against a DTLS 1.2-only server (no sentinel); client certificates
(P-256, Ed25519, optional and absent); `CookiePolicy::WhenNeeded` (still
a HelloVerifyRequest: OpenSSL's DTLS 1.2 hello is small); MTUs of 200
(server) and 400 (client) with a client certificate; flight 4, flight 5
and flight 6 lost (each recovered as RFC 6347 §4.2.4 says: the server's
timer, the client's timer, the client's retransmitted Finished
answered); random loss both ways. The echo example serves three `s_client
-dtls1_2` at once per key type, with client certificates. Nothing of ours
failed against OpenSSL and no new OpenSSL issue was found.

**As done in M11 (dimpl 0.9 and webrtc-rs `dtls` 0.17, DTLS 1.2).** A
workspace of its own, `interop/` (dimpl needs Rust 1.89; the peers'
dependencies stay out of the library's MSRV and cargo-deny checks), run
by the `rust-peers` job of the interop workflow. dimpl 0.9's DTLS 1.2
client, in memory on a virtual clock, 31 cases: each suite (by the
client's choice and by the server's preference), each group, ECDSA P-256
and P-384 keys (dimpl verifies no Ed25519 and is refused cleanly, as is
a client that lists only X25519, or only P-384, against the P-256
certificate: RFC 8422 §5.3, the certificate "MUST respect the client's
choice of elliptic curves"), the HelloVerifyRequest round
trip, client certificates (required, optional, with a P-384 server and
AES-256), MTUs of 300 bytes on one and both sides, the first
ClientHello, the ServerHello datagram, flight 5 and flight 6 lost, all
of them once, 20 % random loss, a DTLS 1.2-only server (no sentinel),
dimpl's dual-version mode (DTLS 1.3 against our default server, DTLS 1.2
against a DTLS 1.2-only one), close_notify from the server. webrtc-rs
`dtls` 0.17.3 (the client rproxy-api's DTLS code uses), over UDP on the
loopback, 32 cases: the two suites it shares with us (it has no
AES-256-GCM and is refused cleanly), each group, each key type,
extended_master_secret required, requested and disabled (refused
cleanly), client certificates (P-256, Ed25519, optional sent and not
sent, required and not sent), the losses above, random loss at the
default MTU and at 400 bytes, MTUs of 300, a DTLS 1.2-only server; the
DTLS-SRTP exporter (RFC 5764 §4.2, no context) compared on both sides.
Every case passes. Found: webrtc-rs's `FragmentBuffer::push` misparses
a record holding a partial handshake fragment followed by another (it
takes the message length for the fragment's), so a fragmented flight 4
(an ECDSA P-384 chain with its intermediate at the default MTU, or any
small MTU) never completed; our DTLS 1.2 flights now end a record after
each partial fragment (§3.8, "As implemented", M11), and those five
cases pass. webrtc-rs/rtc's `rtc-dtls` fixed it on 2026-11-29 (1cc463d5a4); the `dtls` 0.17 line (branch `v0.17.x`) still has it. Not reported upstream yet. Nothing of ours failed against
dimpl.


**After M11: application data records longer than the MTU** (§4.2,
"Application data and the MTU"). OpenSSL 4.1.1: `large_records` (DTLS
1.3) and `dtls12_large_records`, server MTU 200 and s_client MTU 400; 2^14
bytes from s_client (records of 16383 and 1 bytes: s_client writes what
one read of stdin gives) and one record from the server, both recorded.
dimpl 0.9 (`large_records_dtls12`, `large_records_dtls13`) and webrtc-rs
(`large_records`): records of up to 2^14 bytes both ways over MTUs of 400
(webrtc-rs reads datagrams into 8192 bytes and loses longer ones; the
test expects only the echoes that fit). Found: **OpenSSL's DTLS 1.3
receiver refuses a record with the full 2^14 bytes of data** with
record_overflow. `dtls_process_record` (ssl/record/methods/dtls_meth.c,
line 282 in 4.1.1) compares `rr->length` with `max_frag_len` (2^14) after
decryption but before the DTLS 1.3 post-processing removes the content
type byte and the padding, so the 2^14 + 1 bytes of DTLSInnerPlaintext
that RFC 8446 §5.4 allows (and TLS 1.3 in OpenSSL's own TLS record layer,
which checks after `post_process_record`, accepts) are refused.
Reproduced here on 4.1.1 (the echo of a 2^14-byte record: "data length
too long", dtls_meth.c:283), and in the review on the `openssl-4.1`
branch (6be11fd) and master (3733e3e). So the server sends DTLS 1.3
clients that announce no record_size_limit (OpenSSL announces none) at
most 2^14 - 1 bytes of data a record (§4.2), and the `large_records` case
checks that 2^14 is refused locally (`PayloadTooLarge { max: 16383 }`)
while 16383 goes through. Two OpenSSL endpoints hit it too: `s_server
-dtls1_3` writing 16384 bytes from stdin as one record ends the
connection with `s_client -dtls1_3` (16383 bytes, `-dtls1_2` and `-tls1_3`
go through). OpenSSL pull request #34268 (open, 2026-12-07) changes this
check, for Max Fragment Length, and mentions the 16384-byte case; no
issue of ours was filed. Once a fixed OpenSSL is common the cap can be
reconsidered.
**As done in M13 (the DTLS 1.3 client).** OpenSSL 4.1.1's `s_server
-dtls1_3` against the client over UDP on the loopback
(`tests/openssl_client.rs`, 11 tests, 21 cases, in the interop workflow):
OpenSSL's defaults (X25519MLKEM768, the hybrid ClientHello in two
fragments), X25519, P-256 and P-384 (the last two through a
HelloRetryRequest), a hybrid-only client against a server without the
group, the AES-256-GCM and ChaCha20-Poly1305 suites, P-384 (with its
intermediate) and Ed25519 server keys, ALPN (OpenSSL chooses by its own
order), a client certificate required (`-Verify`) and asked for but not
sent, MTUs of 300, KeyUpdates of the client (OpenSSL answers
update_requested) and of the server (`K`), lost datagrams (the server's
ServerHello datagram with `-num_tickets 0`, the client's Finished, the
server's ACK of it, the ClientHello, the ACK of the server's KeyUpdate),
and a wrong name (the client's bad_certificate reaches s_server); each
with data both ways through s_server's standard input and output, and
close. OpenSSL 4.1.1's s_server has no DTLS 1.3 cookie exchange
(`-listen` is DTLS 1.2 only: "DTLSv1_listen: unsupported ssl version";
`-stateless` is TLS only), so the cookie HelloRetryRequest is tested
against our server and dimpl. dimpl 0.9's DTLS 1.3 server against the
client (`interop/tests/dimpl_server.rs`, in memory on a virtual clock, 10
tests): its stateless cookie HelloRetryRequest (on by default) and
without it, the three suites, X25519, P-256 and P-384, a P-384 key,
dimpl's default request for a client certificate (it sees ours), MTUs of
300, the first ClientHello and the first ServerHello lost, 20 % random
loss over 30 seeds, records of up to 2^14 - 1 bytes. The echo example
server and the new `echo_client` talk to each other in the workflow.
Nothing of ours failed against OpenSSL or dimpl once the tests sent data
after the final flight (a test's mistake, now documented on `send`); no
new issue of either peer was found. Our simulator found the weaknesses
of the first designs of the provisional epoch-0 handling ("newest copy
wins", then "answer every HelloRetryRequest"), which led to the
candidates of §3.12 "As implemented (M13)"; the review of the pull
request found their eviction steerable and the reordered flight lost,
which led to the rules there now.

**As done in M13 (the DTLS 1.2 client).** OpenSSL 4.1.1's `s_server
-dtls1_2` and `-dtls` (`tests/openssl_client.rs`, 8 more tests, 20
cases): the default client (both versions, its hybrid ClientHello in two
fragments) and a DTLS 1.2-only one, `-listen` (DTLSv1_listen's
HelloVerifyRequest; it takes a ClientHello in one datagram only, so the
client there has a classical first share or DTLS 1.2 only), the three
suites, P-256, P-384 (OpenSSL signs with ECDSA-SHA256) and Ed25519 keys,
ALPN, a client certificate required, MTUs of 300, lost datagrams both
ways, the name check, and a server with both versions (DTLS 1.3 for the
client with both, DTLS 1.2 and the downgrade sentinel, taken, for the
client with DTLS 1.2 only). dimpl 0.9 `Dtls::new_12` and `new_auto`
(`interop/tests/dimpl_server12.rs`, 8 tests): its HelloVerifyRequest,
the three suites, a P-384 key, a client certificate, MTU 300, the first
ClientHello, the first ServerHello, flight 5 and flight 6 lost, 20 %
random loss over 30 seeds, the version choice of `new_auto`. webrtc-rs
`dtls` 0.17 as the server (`interop/tests/webrtc_server.rs`, 4 tests,
over UDP): the default and a DTLS 1.2-only client, P-256 and Ed25519
keys, P-256 and Ed25519 client certificates it requires, six single
lost datagrams, the DTLS-SRTP exporter compared. Found: webrtc-rs sends
supported_groups in its DTLS 1.2 ServerHello (not defined there, RFC
8422 §5.2); the client ignores it now. dimpl's server sends application
data right after its last flight, which a DTLS 1.2 client drops when
that flight is lost (the harness sends its greeting again on the
client's first data). Nothing else of ours failed against the peers.

**As done in M14 (wolfSSL and pion/dtls).** Two more jobs of the
interop workflow run peers as processes against the server and the
client, DTLS 1.3 and 1.2, over UDP on the loopback
(`tests/handshake/wolfssl.rs` and `pion.rs`, harness in
`tests/handshake/common/peer.rs`; interop/README.md has the details):

- `wolfssl`: wolfSSL 5.9.4's example client and server (GPL-3.0, run as
  a black box: only `./configure --help`, the manual and the programs'
  `--help` are read), built from the GitHub archive of the tag (SHA-256
  pinned, its release signature verified) in an Alpine container with
  `--enable-dtls --enable-dtls13 --enable-dtls-frag-ch
  --enable-curve25519 --enable-ed25519 --enable-mlkem`, statically
  linked and cached. 33 tests: wolfSSL's client against the server
  (its defaults, where the cookie HelloRetryRequest asks for
  X25519MLKEM768 and its second ClientHello comes in fragments;
  `--pqc X25519MLKEM768`; X25519 and P-256; P-384 and Ed25519 keys;
  P-256 and Ed25519 client certificates; KeyUpdates of each side; DTLS
  1.2 with its key types and client certificates) and the client against
  wolfSSL's server (X25519MLKEM768 directly and through a
  HelloRetryRequest with our second ClientHello in fragments; X25519,
  P-256; the three suites; P-384 and Ed25519 keys; client certificates;
  KeyUpdates of each side; DTLS 1.2 alone and from a client with both
  versions). All pass. Found: **wolfSSL's server never answers a first
  ClientHello in fragments** (DTLS 1.3, with or without its cookie, and
  DTLS 1.2), so our default client at its default MTU (a 1381-byte
  hybrid hello in two records) gets no answer; in one datagram (MTU
  1472) the same hello is answered. Our client against wolfSSL's server
  therefore runs on a 1500-byte path; this is wolfSSL's limitation, not
  a reason to change the client (RFC 9147 §5.5 lets any handshake
  message be fragmented). Also: our client's KeyUpdate waits for the
  ACK of its final flight (RFC 9147 §8), which the tests now wait for.
- `pion`: pion/dtls v4.0.3 (MIT) through a small Go peer
  (`interop/pion/`, `go.mod`/`go.sum` pinned), built in a `golang:alpine`
  container without cgo. 34 tests: pion's client against the server
  (its defaults, an X25519 share with X25519MLKEM768 listed: the cookie
  HelloRetryRequest asks for the hybrid share, pion's second
  ClientHello comes in fragments; the hybrid group alone; X25519, P-256,
  P-384; the three suites; P-256 and P-384 keys; client certificates;
  KeyUpdates of each side; DTLS 1.2 with its suites, key types and
  client certificates, and pion with both versions against a DTLS
  1.2-only server) and the client against pion's server (X25519MLKEM768
  with our ClientHello in two fragments; X25519, P-256 and P-384; pion's
  server always sends a HelloRetryRequest with a cookie; the suites, P-384 with its intermediate and
  Ed25519 keys, a client certificate, KeyUpdates of each side; DTLS 1.2
  alone, from a client with both versions and to a pion with both
  versions). All pass. Found: **pion/dtls v4.0.3 refuses every
  certificate signed with Ed25519** (`signaturehash.FromCertificate`
  gives `{hash.None, Ed25519}`, the default list has `{hash.Ed25519,
  Ed25519}`), so our Ed25519 server key and Ed25519 client certificates
  are not tested against pion as the verifier; pion's Ed25519
  certificates are verified by ours.

Nothing of ours failed against wolfSSL or pion; neither finding is
reported upstream yet.

### 9.6 State-machine learning and scanning

DTLS-Fuzzer and model learning (as in the published DTLS state machine
learning work) and TLS-Attacker can find state machine bugs that unit tests
miss. Planned after the server is feature complete; licences and DTLS 1.3
support of these tools to verify before use.

#### As implemented (M14)

The workflow `.github/workflows/state-learning.yml` (weekly and on
demand; not a required check) runs two tools; state-learning/README.md
has the files and how to run them locally.

**Licences.** DTLS-Fuzzer (assist-project/dtls-fuzzer) is MIT. Its
learning library, ProtocolState-Fuzzer, is GPL-3.0: DTLS-Fuzzer's Maven
build fetches it as a jar and it is run as a tool only; its source is
not read, copied or linked. TLS-Attacker and TLS-Scanner are Apache-2.0
(checked in their repositories, and the x509-attacker library's POM).
TLS-Anvil has no clear licence and is not used.

**Learning.** DTLS-Fuzzer (pinned commit; its TLS-Attacker v6.3.4 with
DTLS-Fuzzer's DTLS 1.3 patch) learns a Mealy machine with TTT, checked
by the full handshakes first (`SAMPLED_TESTS`, state-learning/tests/),
then 3000 random Wp tests and, for DTLS 1.3, the Wp method (depth 1).
With DTLS 1.2's longer handshakes the Wp method did not finish within
the five and a half hours a run may take (GitHub stops a job at six), so
DTLS 1.2 has no Wp method, and its random tests run in four threads, each
with its own SUT on its own port (DTLS-Fuzzer's `${sul.port}`; DTLS 1.3
stays on one thread: with several, TLS-Attacker's DTLS 1.3 key
derivation, which DTLS-Fuzzer's patch gives a static context, threw an
exception). The DTLS 1.2 server models learned this way are the same
machines as the ones learned with the Wp method before it ran out of
time.

`models.py check` also runs the handshakes of state-learning/tests/ on
the learned model: a model in which one of them (that the configuration
admits) does not end in an echo is incomplete and fails the job. This
caught the case below that random tests miss. Ten configurations: the server in DTLS 1.3 and
DTLS 1.2, each with no client certificate, an optional one and a
required one; the client in DTLS 1.3 and DTLS 1.2, with and without a
client certificate. ECDHE on P-256, ECDSA P-256 certificates (dtls13 does
no RSA; DTLS-Fuzzer's examples use RSA), TLS_AES_128_GCM_SHA256 and
TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256; classical groups only
(TLS-Attacker has no X25519MLKEM768); the server always makes the
cookie exchange.

The system under test is `examples/learning_sut.rs`, which DTLS-Fuzzer
starts for each test (`-cmd`) on a fixed port with the test keys of
state-learning/keys/. It speaks one version, echoes application data
both ways and never exits on its own. Its retransmission timer starts at
one hour and it has no idle timeout: with the default 1 s timer a
retransmitted flight would show in some runs of a test and not in
others, so the models leave timing out. Retransmissions caused by a
message (a repeated flight from the peer) are learned. The server binds
its socket before anything else; the start-up (about 200 ms of CPU,
nearly all of it aws-lc's first random bytes) is covered by a 600 ms
`-startWait`.

Each learned model is checked by `state-learning/scripts/models.py
check` (application data only after the peer's Finished; before it the
peer's Certificate and CertificateVerify when required, or the server's
Certificate and CertificateVerify or ServerKeyExchange for the client;
the server's ServerHello only after the cookie exchange) and compared
with the committed model in state-learning/models/ as machines (up to
the names of states; DTLS-Fuzzer's own `diff_hyps.sh` compares the
files as text). A difference fails the job with the shortest input word
on which the two models answer differently.

**What the tools needed.** Three fixes to the tools, kept as patches in
state-learning/patches/:

- TLS-Attacker parsed only the first handshake message of a record and
  dropped the rest. dtls13 packs a flight into as few records as fit
  (RFC 9147 §5.5 and RFC 6347 §4.2.3 allow it), so the learner lost the
  server's CertificateRequest, Certificate, CertificateVerify and
  Finished, computed a wrong transcript and never finished a handshake.
- TLS-Attacker threw a NullPointerException for a DTLS 1.3 record in an
  epoch without keys (the learner's Finished before any ServerHello,
  then an ACK) and for a record too short to mask its sequence number,
  which ended the run.
- DTLS-Fuzzer paired received messages with records one to one and
  threw an IndexOutOfBoundsException once a record carried several.

And three settings: the client's start is waited for in the learner's
first input, not with a `-startWait` (a ClientHello that arrives before
DTLS-Fuzzer's first step makes its receiver fail); a ClientHello that
bounced because the learner was not listening yet (its first test, while
the JVM warms up) starts the client's connection again, as long as
nothing came back; and the full handshakes are tried first, because
the DTLS 1.2 client needs four silent inputs in a row (ServerHello,
Certificate, ServerKeyExchange, ServerHelloDone) before it answers,
which random tests did not find: without them the client was learned as
three states.

**Not learned: the DTLS 1.2 client after a HelloVerifyRequest.** The
handshake after a HelloVerifyRequest completes when it is run alone
(`-test`) and early in learning, but the learner did not keep it: a
later counterexample of the random tests made TTT merge the state after
the HelloVerifyRequest with another one, and DTLS-Fuzzer's
`SAMPLED_TESTS` runs each handshake of its file only once, so nothing
tested the path again (listing the oracle twice did not help; L* was too
slow to finish; the Wp method finds it but does not finish in time). The
client's DTLS 1.2 alphabet therefore has no HelloVerifyRequest; the unit
tests (tests/handshake/client12.rs) and the interop tests against
OpenSSL, wolfSSL and pion cover it.

**Results** (December 2026; at least two workflow runs per
configuration learned the same machines, up to the names of states; no
non-determinism on the runners; DTLS 1.2 with four threads of random
tests; one thread took 4.9 to 5.3 hours for the DTLS 1.2 server and
learned the same machines):

| configuration | states | tests | hours |
| --- | --- | --- | --- |
| server, DTLS 1.3, no client certificate | 5 | 3531 | 2.8 |
| server, DTLS 1.3, optional client certificate | 9 | 4139 | 3.3 |
| server, DTLS 1.3, required client certificate | 9 | 4079 | 3.3 |
| server, DTLS 1.2, no client certificate | 11 | 14256 | 0.9 |
| server, DTLS 1.2, optional client certificate | 16 | 15956 | 1.1 |
| server, DTLS 1.2, required client certificate | 18 | 16312 | 1.2 |
| client, DTLS 1.3, with a client certificate | 16 | 10679 | 3.4 |
| client, DTLS 1.3, without | 16 | 10679 | 3.4 |
| client, DTLS 1.2, with a client certificate (no HelloVerifyRequest) | 10 | 14364 | 0.6 |
| client, DTLS 1.2, without (no HelloVerifyRequest) | 10 | 14364 | 0.6 |

In every model application data is echoed only after the peer's
Finished, on the handshake paths only (`models.py summary` lists them:
with and without the HelloRetryRequest or HelloVerifyRequest, with and
without a CertificateRequest, with an ACK of the server's flight first);
no path skips the client's CertificateVerify after its Certificate, the
server's Certificate and CertificateVerify (DTLS 1.3) or
ServerKeyExchange (DTLS 1.2), or the cookie exchange.

Found and fixed:

- **An out-of-order message was refused with the alert of its body's
  decoding.** Mid-handshake, the DTLS 1.3 server answered TLS-Attacker's
  third ClientHello (protected, with its cookie extension twice) with
  illegal_parameter, the duplicate extension's alert; RFC 8446 §4 asks
  for unexpected_message for any message out of order. The DTLS 1.3
  server and client now check the type against the state before they
  decode the body (which a state that cannot take the message no longer
  parses); regression tests in tests/handshake/state_machine.rs and
  client_rules.rs.

Seen, and as designed (no change):

- The client drops a second HelloRetryRequest (message_seq 1) without
  an alert, where RFC 8446 §4.1.4 says "MUST abort ... with an
  unexpected_message alert": unprotected input is provisional and never
  fatal (§3.12, "As implemented (M13)"), so a forged one cannot end the
  handshake. Likewise an epoch-0 ACK while the ClientHello is out makes
  the client send it again, and an epoch-0 alert while ClientHello2 is
  out sends ClientHello1 again (both rate-limited).
- The DTLS 1.2 server takes the client's flight 5 provisionally (§3.12,
  "As implemented (M11)"): a message out of order, an empty Certificate
  where one is required, or epoch-0 alerts get no answer, and the
  Finished that follows does not complete the handshake (no alert).
  After the handshake a ClientHello gets a no_renegotiation warning and
  the connection goes on (RFC 5746, RFC 5246 §7.2.2).
- After its final flight the DTLS 1.2 client sends it again when another
  message of the server's flight 4 arrives (the server may have missed
  it; rate-limited).
- The DTLS 1.3 server acknowledges the client's Certificate and
  CertificateVerify at once after the client acknowledged the server's
  flight, and otherwise after a quarter of the retransmission timer
  (RFC 9147 §7.1 leaves the choice to the implementation); with the SUT's
  one-hour timer the second is never seen.
- An empty Certificate from the server ends the client's handshake with
  decode_error (RFC 8446 §4.4.2.4); an empty one from the client, where
  the server requires a certificate, with certificate_required.

Artefacts of the learner, not of dtls13: after TLS-Attacker sends a
ClientHello again mid-handshake, or a ChangeCipherSpec before its
ClientKeyExchange, its own transcript or keys no longer match, and the
handshake never completes on those paths (dtls13 stays silent, as the
provisional rules above say). On a loaded machine the SUT's start-up
sometimes outlasted `-startWait`, and the learner reported
non-determinism in the first answer; the 600 ms start wait removes it
on the runners.


**Scanning.** TLS-Scanner v7.8.2a (the Docker image pinned by digest)
with `-dtls` against the echo example; the JSON report and the log are
an artifact, not a gate. It reports "not handshaking" and scans nothing:
its DTLS base configurations send a DTLS 1.2 ClientHello without the
extended_master_secret extension, which dtls13 requires (RFC 7627, §2),
so the server answers handshake_failure; and it sends no DTLS 1.3
ClientHello (a DTLS 1.3-only server drops all its hellos as
`DropReason::UnsupportedVersion`). Its command line has no option to add
the extension. The job stays, to notice when a TLS-Scanner release can
scan it.

### 9.7 Coverage

`cargo llvm-cov` in CI reports line and branch coverage per module
(`crates/dtls13/src/<module>/`; per crate until M14). Goals: 90%
lines for codec, record, fragment, cookie and keys; 85% for handshake and cert.
Reported from the first crate, enforced (as a failing check) once two crates
exist, so the threshold does not block early scaffolding.

**As implemented (M14).** The job `coverage` of ci.yml runs the unit and
integration tests with all features under `cargo llvm-cov` and fails when a
module is below its goal (`.github/scripts/coverage.py`, which adds up the
lines of `crates/dtls13/src/<module>/`); the table goes to the job summary
and `lcov.info` to an artifact. Only lines are enforced: branch coverage
needs a nightly compiler (`--branch`) and is not measured yet. `crypto` has
no goal and is reported only. At the start (2026-12-13): codec 97.9%,
record 94.3%, fragment 96.1%, cookie 98.6%, keys 97.4%, handshake 89.4%,
cert 95.1% (crypto 88.1%).

### 9.8 CI jobs

Now: `fmt`, `clippy`, `test`, `deny`, `doc`, `msrv` (all required candidates),
and since M9 the separate workflow `interop.yml` with the job `openssl` (not
required yet). Since M14 `coverage` (§9.7), the workflows `fuzz.yml` (short,
each pull request) and `fuzz-long.yml` (weekly) (§9.3), and `scorecard.yml`
(OpenSSF Scorecard, weekly and on push to main), none required yet.
Later: more `interop` peers (dimpl, webrtc-rs,
wolfSSL), `sim` (many seeds, nightly), `semver-checks` (cargo-semver-checks
from the first release).

---

## 10. Milestones

Each step is one pull request (or a few small ones), with its tests.

1. **M1 `dtls13-codec`, records.** Code point newtypes, `Reader`/`Writer`,
   DTLSPlaintext, the unified header, demultiplexing, handshake fragment
   header, ACK, alert. proptest and fuzz targets for these.
2. **M2 `dtls13-codec`, handshake messages.** ClientHello (1.2 and 1.3 views),
   ServerHello/HRR, HelloVerifyRequest, extensions listed in §3.5,
   EncryptedExtensions, Certificate, CertificateRequest, CertificateVerify,
   Finished, KeyUpdate, ServerKeyExchange/ClientKeyExchange.
3. **M3 `dtls13-crypto`.** Traits and the aws-lc-rs provider; the provider
   conformance suite; deny.toml gains the licences aws-lc-rs needs.
4. **M4 `dtls13-keys`.** Key schedule with RFC 8448 vectors; transcript; the
   1.2 PRF and EMS.
5. **M5 `dtls13-record`.** Protection for 1.3 and 1.2, replay window, sequence
   reconstruction, limits.
6. **M6 `dtls13-fragment`.** Reassembly, fragmenter, flights, timer, ACK
   tracking.
7. **M7 `dtls13-cookie` and `dtls13-cert`.**
8. **M8 `dtls13-handshake`: DTLS 1.3 server.** Acceptor with the cookie HRR,
   server state machine, X25519 and ECDHE groups, ECDSA and Ed25519 server
   keys, client certificates, KeyUpdate, close. The simulator (`dtls13-sim`).
9. **M9 facade, echo example, OpenSSL 4.1 interop.** The `dtls13` crate gets
   its features; `examples/echo_server.rs`; the interop workflow with OpenSSL
   4.1 and the recorded-handshake vectors.
10. **M10 X25519MLKEM768.** The hybrid group, the pending ClientHello pool for
    fragmented hellos, the HRR group request; interop with OpenSSL 4.1.
    (Done: §7, "As implemented (M10)"; §9.5.)
11. **M11 DTLS 1.2 server.** HVR, the 1.2 state machine, EMS, downgrade
    sentinel; interop with OpenSSL, webrtc-rs, dimpl. (Done: §3.12, "As
    implemented (M11)"; §9.5.)
12. **M12 rproxy integration.** Replace `dtls` 0.17 in rproxy-api's DTLS
    termination (in rproxy's repository); close rproxy #383.
13. **M13 client side** (1.3 then 1.2) for re-encryption towards backends;
    rproxy's upstream DTLS. (DTLS 1.3 and DTLS 1.2 done: §3.12, "As
    implemented (M13)"; §3.11; §9.5.)
14. **M14 hardening.** Coverage threshold, long fuzzing, wolfSSL interop,
    state-machine learning tools, first crates.io release. (Done: one
    crate, `dtls13`, with the former crates as modules, §3.13 "As
    implemented (M14)", §11; coverage thresholds §9.7; fuzzing in CI §9.3;
    wolfSSL and pion/dtls interop §9.5; state-machine learning §9.6;
    released as 0.1.0.)
15. **Later.** Connection IDs; SecP256r1MLKEM768 and SecP384r1MLKEM1024;
    `dtls13-tokio`; resumption if needed.

---

## 11. Decisions

Decided by the owner on 2026-12-09 (these were the open questions of the first
draft).

- **Scope of `dtls13-codec`: DTLS only.** It encodes and decodes DTLS records
  and DTLS handshake messages, nothing else. QUIC is out of scope for this
  project: QUIC carries TLS 1.3 handshake messages in its own CRYPTO frames and
  uses none of DTLS's record layer, fragmentation, retransmission or cookies
  (in rproxy, QUIC is terminated by quinn and rustls, and its Initial packets
  are sniffed by rproxy itself). The only overlap is the bodies of TLS 1.3
  handshake messages and extensions; if another project ever needs them, they
  can be split into their own crate then. Using the AEAD-based mask from
  `aws_lc_rs::aead::quic` for DTLS 1.3 record number encryption (RFC 9147
  §4.2.3 specifies the same construction as RFC 9001 §5.4) is a use of a
  primitive, not QUIC support.
- **Q1. Cookies: always on** in rproxy. The cookie exchange is the
  amplification defence, and rproxy has no case where it can be skipped.
- **Q2. Default limits: as proposed** (ClientHello 8 KiB, client Certificate
  16 KiB, handshake deadline 30 s, timer cap 60 s). rproxy can override them.
- **Q3. Versioning: lockstep** for all crates. (Moot since 2026-12-13: one
  crate is published, see below.)
- **Q4. Crypto traits: our own small `CryptoProvider`**, shaped for what DTLS
  needs, not rustls's.
- **Q5. MSRV: 1.88.**
- **Q6. Post-quantum: not required by default.** X25519MLKEM768 is preferred
  first; `require_post_quantum` exists and is off. SecP256r1MLKEM768 comes
  later, not before the first release.
- **Q7. `no_std`: not a goal.**
- **Q8. A ready-made `Endpoint` in the facade: later**, after the first
  release; useful for projects without their own session table.
- **Q9. Connection IDs: after the client side.**
- **Q10. Cookie binding: IP address and port.**
- **Q11. Interop builds: yes.** CI may build OpenSSL 4.1 and wolfSSL from
  source tarballs (hash-pinned, cached). wolfSSL is run only, never read.
- **Q12. `dtls13-sim`: published**, so users can test their own integrations.
  (Superseded on 2026-12-13: only `dtls13` is published, see below;
  `dtls13-sim` stays a workspace crate for the tests.)

Decided by the owner on 2026-12-13.

- **One published crate, `dtls13`, with modules.** Before the first
  crates.io release (0.1.0), the eight library crates (`dtls13-codec`,
  `-crypto`, `-keys`, `-record`, `-fragment`, `-cookie`, `-cert`,
  `-handshake`) are merged into `dtls13` as modules; only `dtls13` will
  ever be published, and its name is final. This supersedes the family of
  crates of §3.1 (the `dtls13-` prefix for every crate) and makes Q3
  (lockstep versioning) moot. The public paths (`dtls13::codec::...`,
  `dtls13::server::...` and so on) are the ones the facade had, and the
  features keep their meaning (§3.13, "As implemented (M14)").

---

## 12. Things not verified

- ~~The rule for record sequence numbers of the ServerHello after a stateless
  HRR in DTLS 1.3~~: checked in M8, RFC 9147 has none (§3.12, "As
  implemented (M8)"); OpenSSL 4.1.1 numbers them as we do (M9).
- ~~RFC 9846 §9.3's exact new requirements for TLS 1.2~~: checked in M4.
  §9.3 is "Protocol Invariants" (rules for extensible fields that apply to
  every version) and does not mention extended master secret; RFC 9325
  §3.5 is what makes its support a MUST (§3.10, "As implemented").
- ~~aws-lc-rs API details~~: verified in M3 (§3.6, "As implemented"). The
  `kem` module also has ML-KEM-1024, for SecP384r1MLKEM1024 later.
- ~~The licences aws-lc-sys declares~~: verified in M3. aws-lc-sys 0.47
  declares ISC, Apache-2.0, MIT and BSD-3-Clause (with MIT-0 only as an
  alternative); "OpenSSL" is not needed (deny.toml has the reasoning).
- ~~Whether OpenSSL 4.1 offers X25519MLKEM768 in DTLS 1.3 by default~~:
  yes, first, with a share (checked in M9, §9.5).
- wolfSSL build flags for DTLS 1.3 and its example programs (from its
  documentation only).
- pion/dtls DTLS 1.3 status; DTLS-Fuzzer and TLS-Attacker DTLS 1.3 support and
  licences.
- RFC 9147 errata relevant to the implementation: checked for M5 (§3.7,
  "As implemented"); check again before M8.
- ~~Size estimates for ClientHello and server flights (§7.2, §7.5)~~:
  measured in M10 with OpenSSL 4.1.1 (§7, "As implemented (M10)").

[RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
[RFC 8446]: https://www.rfc-editor.org/rfc/rfc8446
[RFC 9846]: https://www.rfc-editor.org/rfc/rfc9846
[RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
[RFC 5246]: https://www.rfc-editor.org/rfc/rfc5246
[RFC 7627]: https://www.rfc-editor.org/rfc/rfc7627
[RFC 8422]: https://www.rfc-editor.org/rfc/rfc8422
[RFC 5289]: https://www.rfc-editor.org/rfc/rfc5289
[RFC 7905]: https://www.rfc-editor.org/rfc/rfc7905
[RFC 6066]: https://www.rfc-editor.org/rfc/rfc6066
[RFC 7301]: https://www.rfc-editor.org/rfc/rfc7301
[RFC 8449]: https://www.rfc-editor.org/rfc/rfc8449
[RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024
[RFC 9954]: https://www.rfc-editor.org/rfc/rfc9954
[RFC 9146]: https://www.rfc-editor.org/rfc/rfc9146
[RFC 8448]: https://www.rfc-editor.org/rfc/rfc8448
[RFC 8701]: https://www.rfc-editor.org/rfc/rfc8701
[RFC 9325]: https://www.rfc-editor.org/rfc/rfc9325
