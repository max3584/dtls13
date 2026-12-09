# Changelog

All notable changes to `dtls13` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- `dtls13::codec`, a re-export of `dtls13-codec`.
- `dtls13::crypto`, a re-export of `dtls13-crypto`, and the default feature
  `aws-lc-rs` that builds its aws-lc-rs provider.
- `dtls13::keys`, a re-export of `dtls13-keys`.
- `dtls13::record`, a re-export of `dtls13-record`.
- `dtls13::fragment`, a re-export of `dtls13-fragment`.
- `dtls13::cookie`, a re-export of `dtls13-cookie`.
- `dtls13::cert`, a re-export of `dtls13-cert`, and the default feature
  `webpki` that builds its rustls-webpki client certificate verifier.
- `dtls13::handshake`, a re-export of `dtls13-handshake` (the DTLS 1.3
  server); the `aws-lc-rs` feature also gives it `ServerConfig::builder`.
