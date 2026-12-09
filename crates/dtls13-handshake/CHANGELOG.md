# Changelog

All notable changes to `dtls13-handshake` are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- `Acceptor` (RFC 9147 §5.1): the stateless first step of a DTLS 1.3
  server. A ClientHello without a cookie gets a HelloRetryRequest whose
  cookie (`dtls13-cookie`) carries the cipher suite, the requested group,
  `Hash(ClientHello1)` and a digest of the ClientHello fields ClientHello2
  must repeat (RFC 8446 §4.1.2); nothing is kept and nothing is allocated
  (a counting-allocator test). A valid cookie gives a `ServerConnection`
  whose transcript restarts from the cookie (RFC 8446 §4.4.1); an invalid
  one gets illegal_parameter. Before the address is validated nothing else
  is answered, and replies stay within three times the datagram.
  `CookiePolicy::Always` and `CookiePolicy::WhenNeeded`; `ChooseConfig`
  picks the configuration per ClientHello; `Acceptor::is_client_hello` and
  `Acceptor::client_hello_random` route datagrams cheaply;
  `Acceptor::accept_requiring_cookie` and
  `AcceptedHello::may_replace_existing` keep a live association from
  being replaced by an unvalidated ClientHello (RFC 9147 §5.11).
- `ServerConnection`: the DTLS 1.3 server state machine. ServerHello,
  EncryptedExtensions (server_name, ALPN, record_size_limit), Certificate,
  CertificateVerify and Finished; retransmission on timeout, on a partial
  ACK and (rate-limited) on the client's retransmission (RFC 9147 §5.8); the
  client's Finished verified in constant time; ACKs (RFC 9147 §7);
  application data decrypted in place (`Incoming`); close_notify; alerts
  sent once; the handshake deadline; exporters; `memory_usage` and
  `Stats`. Unprotected (epoch-0) alerts, ACKs and handshake fragments are
  never trusted.
- `ServerConfig` and its builder: cipher suites and groups in order of
  preference, the certificate resolver, ALPN, limits, timers, MTU,
  record_size_limit, the wall clock (`TimeProvider`).
- `Error` with `Disposition` and the alert of each error; `Event`.
