# Contributing

Thank you for helping. The design and the plan are in
[docs/DESIGN.md](docs/DESIGN.md); read it before a large change.

## Which implementations you may read

This project is MIT-licensed and is written from the specifications (the RFCs).
When you look at another implementation for reference, read only ones whose
licenses are compatible with MIT:

- OpenSSL (Apache-2.0)
- BoringSSL (ISC / OpenSSL)
- pion/dtls (MIT)
- rustls (Apache-2.0 / MIT / ISC)
- dimpl (MIT / Apache-2.0)
- webrtc-rs `dtls` / `rtc-dtls` (MIT / Apache-2.0)

Do **not** read wolfSSL or any other GPL-licensed code, and do not copy code
from anywhere. GPL implementations may be *run* as interoperability peers in CI,
but their source must not be read. When a comment or document cites a reference
implementation, cite only the ones above, and prefer citing the RFC section.

## No home-made cryptography

Cryptographic primitives (AEAD, HKDF / HMAC, hashes, ECDHE, ECDSA, Ed25519,
ML-KEM, random numbers) come from a crypto provider (aws-lc-rs by default)
through the `CryptoProvider` trait. Do not implement a primitive, and do not
compare secrets with `==`: use the provider's constant-time comparison.

## Small modules

Each part of the protocol is its own module of the `dtls13` crate
(`crates/dtls13/src/<module>/`), with its own tests
(`crates/dtls13/tests/<module>/`, the test `<module>_<name>`). Keep the
dependencies between the modules acyclic and shallow (see the module layout
in the design). The library does not open sockets, read the clock, spawn
threads or depend on an async runtime: time and datagrams are passed in.

## Tests

- Every change comes with tests. Parsers get round-trip property tests and a
  fuzz target; state machines get negative tests (malformed, reordered, lost,
  duplicated and forged input) as well as the happy path.
- Use the RFC test vectors where they exist, and say in the test which RFC
  section and vector it comes from.
- No input from the network may cause a panic, an unbounded allocation or an
  unbounded loop.

## Before you open a pull request

```sh
cargo fmt --all --check
cargo fmt --all --check --manifest-path fuzz/Cargo.toml
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features
cargo deny check
```

Use the default rustfmt settings. Public items need doc comments
(`#![deny(missing_docs)]`), and the crates use `#![forbid(unsafe_code)]`.

User-visible changes get a line in `crates/dtls13/CHANGELOG.md` under
"Unreleased" (see "Library hygiene" in the design).

## Review

Every pull request to `main` gets an automatic review from GitHub Copilot,
again on each new push (a repository ruleset). Its approval may count as a
review, but it is no substitute for reading the change: the maintainer still
reviews every pull request, and the CI checks above must all pass. Copilot
does not review lock files, so dependency updates that only touch
`Cargo.lock` or `go.sum` are reviewed by reading the upstream changes.

## Releases

1. A pull request sets the version in the workspace `Cargo.toml` (and the
   lock files) and turns "Unreleased" in the changelog into the version and
   date.
2. After it is merged and main's CI is green, tag that commit on main:
   `git tag -a vX.Y.Z -m "dtls13 X.Y.Z"` and push the tag.
3. `.github/workflows/release.yml` checks that the tag matches the crate's
   version and is on main, and publishes to crates.io with Trusted
   Publishing (no stored token). Then write the GitHub release.
