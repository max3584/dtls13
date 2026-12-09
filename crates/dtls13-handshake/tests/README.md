# Tests of dtls13-handshake

The peer is a test-only DTLS 1.3 client, `common/client.rs`, built from the
same crates as the server (the real client comes with milestone M13). It
checks what a client checks (the server's CertificateVerify and Finished,
the downgrade sentinel, the HelloRetryRequest rules), so a server bug shows
up as a client failure, and it can break the rules on purpose
(`Misbehave`). The fuzz targets use it too. The certificates are the
fixtures of dtls13-cert (`../dtls13-cert/tests/fixtures/`), the recorded
hellos the dimpl 0.9.0 and OpenSSL 3.5.7 captures of dtls13-codec
(`../dtls13-codec/tests/vectors/`).

| Test | What it checks | Against |
|---|---|---|
| `src/*.rs` (unit) | Host names, the bounded lists, the HelloRetryRequest as a function of its inputs, alert levels, ClientHello detection, error dispositions and alerts | RFC 6066 §3; RFC 8446 §4.1.4, §6; RFC 9147 §5.1 |
| `handshake.rs` | Every cipher suite with every group and every server key type (27 handshakes), application data both ways; the server's preference; a HelloRetryRequest that asks for the preferred group, or carries the cookie only; server_name acknowledged; ALPN; record_size_limit answered and honoured; exporters agree; several records in one datagram; close_notify both ways; the round trips and datagrams of a handshake; a small MTU; configuration checks | RFC 8446 §4.1.1, §4.2.8, §4.3.1, §6.1, §7.5; RFC 9147 §4.3, §5.5, §5.7; RFC 6066 §3; RFC 7301 §3.2; RFC 8449 §4; docs/DESIGN.md §7.3, §7.4 |
| `acceptor.rs` | The HelloRetryRequest (message_seq 0, the record number, the special random, legacy fields, extension order, a key_share request only when needed); replies before validation within three times the hello and smaller for realistic ones; exactly one connection for a valid ClientHello2; cookies from another address or port, changed in any byte, of another server, expired, after one and two rotations; what is not a ClientHello is dropped without an alert (empty, garbage, protected records, other messages, epoch 1, fragments, undecodable hellos); DTLS 1.2-only hellos; no common suite; choosing and refusing by server name; ClientHello2 that changes its random or suites, or ignores the requested group; the rules of RFC 9147 §5.3, RFC 8446 §4.1.2, §4.2.3, §4.2.8, §4.2.11, §9.2 and RFC 6066 §3 each with its alert after validation; no common scheme, group or application protocol; `CookiePolicy::WhenNeeded` and its three-times budget | RFC 9147 §5.1, §5.2, §5.3, §5.4; RFC 8446 §4.1.2, §4.1.4, §4.2.3, §4.2.8, §4.2.11, §9.2; RFC 7301 §3.2; docs/DESIGN.md §5.1, §5.2, §5.7, §7.3 |
| `state_machine.rs` | A bad or wrong-length Finished (decrypt_error); every unexpected message type in place of Finished, protected ClientHello and ServerHello; a message after Finished in its record; broken protected fragments (undecodable, changed bytes, disagreeing lengths, too large); application data in epoch 2; unknown and ChangeCipherSpec content types; an ACK naming a higher epoch, a malformed ACK; received fatal alerts (no answer), a malformed alert, user_canceled; unprotected alerts, ACKs and handshake fragments (forged) change nothing; early data (epoch 1) and application data before Finished discarded; records that fail deprotection dropped silently; send and export before the handshake; data after close_notify; retransmission on timeout (1 s, then 2 s), the 30 s deadline, the limit of 7; a retransmitted ClientHello resends once per timer value; a new ClientHello reported once; a partial ACK resends only the rest; a lost final ACK sent again; the handshake keys retired after the grace period; memory under hostile fragments and once established | RFC 8446 §4, §4.4.4, §5, §5.1, §6, §6.1, §6.2; RFC 9147 §4.5.2, §5.5, §5.8.1, §5.8.2, §5.10, §5.11, §6.1, §7, §7.2, erratum 8108; docs/DESIGN.md §5.4, §5.5 |
| `simulation.rs` | The server and the client over `dtls13-sim`, 1000 seeds (`SIM_SEEDS`, `SIM_SEED`): loss 0 to 50 %, duplication up to 30 %, jitter up to 300 ms, MTUs of 1200, 600 and 300 bytes, a path MTU that drops to 480 and rises to 900, forged unprotected datagrams in half the seeds; each run completes and echoes a datagram (10,000 seeds passed locally). 200 seeds of KeyUpdates in both directions to epoch 8 with loss up to 30 %, duplication and jitter, half with a client certificate (2,000 passed locally). A seed replays exactly; a perfect network takes three round trips; RFC 9147 Figure 12 (a lost ServerHello resent on the client's empty ACK before the timer); a partial ACK of the first flight before the client's flight (OpenSSL issue #33242); a flight that never arrives ends in HandshakeTimeout; eight clients at once | RFC 9147 §5.8, §6, §7.1, §7.2, §8; docs/DESIGN.md §9.2 |
| `client_auth.rs` | The CertificateRequest (empty context, the verifier's schemes and CA names); none without a verifier or with `never_request`; P-256, P-384 (with its intermediate) and Ed25519 clients authenticated, `peer_certificates` the chain; mandatory without a certificate (certificate_required); optional without one, or with an empty Certificate; a refused chain (unknown_ca when mandatory, unauthenticated when optional, a missing intermediate); validity from the configuration's clock (certificate_expired); a bad CertificateVerify ends the handshake mandatory or not, also after a refused chain (decrypt_error); a scheme not offered or not the key's (illegal_parameter); a non-empty context; a missing Certificate or CertificateVerify (unexpected_message); the client flight resent after a loss; memory | RFC 8446 §4.3.2, §4.4.2, §4.4.2.4, §4.4.3; docs/DESIGN.md §3.11 (the TODO list), §5.4 |
| `key_update.rs` | The client's KeyUpdate (epoch 4, data after it), update_requested answered, the server's own (no new keys until the ACK, then epoch 4), 20 updates in turn, a server three epochs ahead of the client and the other way round; a KeyUpdate before the handshake, in the handshake epoch, twice before the new keys are used, or malformed; acknowledged and retransmitted both ways; unacknowledged until the limit (KeyUpdateTimeout); old-epoch records read until the grace period ends; an update of its own near the AEAD limit; update_requested answered once per interval; refused before the handshake and after close | RFC 8446 §4.6.3, §5.1; RFC 9147 §4.2.1, §4.5.3, §5.8.4, §7, §8 |
| `captures.rs` | dimpl 0.9.0's ClientHello1 gets a cookie-only HelloRetryRequest smaller than the hello; dimpl's ClientHello2, with its own server's cookie, gets illegal_parameter (with ClientHello2's record number); dimpl's dual-version hello is answered as DTLS 1.3 | dimpl 0.9.0 (`dimpl-0.9.0_dtls13_00`, `_02`, `auto_00`); RFC 9147 §5.1 |
| `allocation.rs` | A counting allocator: the HelloRetryRequest (with and without a group), the illegal_parameter for a bad cookie and the drops allocate nothing; a valid ClientHello2 does | docs/DESIGN.md §4.1, §9.1 |
| `properties.rs` | proptest: arbitrary datagrams and changed genuine ClientHellos into the acceptor (replies within three times, no connection without a cookie); arbitrary datagrams into a connection (memory bounded, the handshake still completes) | RFC 9147 §5.1; docs/DESIGN.md §5.4 |
| `openssl.rs` | Ignored by default: `openssl s_client -dtls1_3` (OpenSSL 4.1 or later, `OPENSSL_BIN`) against the server over UDP on the loopback, with an echo. Skips itself when the binary has no `-dtls1_3` | OpenSSL 4.1 (milestone M9 builds it in CI) |

The fuzz targets `acceptor` and `server_handshake` are in `fuzz/` (seeds in
`fuzz/seeds/`).

Also checked by hand (not in CI, milestone M9 adds the interop workflow):
the dimpl 0.9.0 DTLS 1.3 client against this server, in memory, with the
P-256 and P-384 keys (complete handshakes with the cookie exchange and an
application data echo), and with 20 % random loss in both directions
from a seeded generator: 200 of 200 seeds complete (an earlier run with a
fixed "every 5th datagram" pattern failed only because the pattern kept
hitting the client's resent Finished, a property of the harness). With the Ed25519 key, dimpl offers no Ed25519
scheme and gets handshake_failure, as it should. With a
`WebPkiClientVerifier` trusting `root-p256`, dimpl's client certificate
(`client-p256`) is verified and `peer_certificates` returns it (P-384
server key, 20 % loss: 200 of 200 seeds). Six server KeyUpdates, every
other one with update_requested, take the server to epoch 9 and dimpl to
epoch 6; dimpl answers the requests and acknowledges the server's
KeyUpdates from its lower epoch, which is what the relaxed ACK rule after
the handshake (docs/DESIGN.md §3.12) allows. With 20 % loss 198 of 200
seeds complete; in the other two the server's KeyUpdate and dimpl's ACKs
were lost often enough that the server gave up after 7 retransmissions
(`KeyUpdateTimeout`), as configured.
