# State-machine learning and scanning

What the workflow `.github/workflows/state-learning.yml` runs every week
(and on demand), and what it found. The design notes are in
docs/DESIGN.md §9.6.

- **Learning.** [DTLS-Fuzzer](https://github.com/assist-project/dtls-fuzzer)
  learns a Mealy machine of the dtls13 server and client: it sends
  sequences of abstract inputs (`CLIENT_HELLO`, `CERTIFICATE`, `FINISHED`,
  `APPLICATION`, ...) through TLS-Attacker, records the abstract outputs,
  and builds the smallest machine that explains them (TTT, checked with
  the full handshakes of `tests/`, random Wp tests (in four threads for
  DTLS 1.2) and, for DTLS 1.3, the Wp method). The system under test is
  `crates/dtls13/examples/learning_sut.rs`, started afresh for each test.
- **Regression.** Each learned model is checked for the handshake
  properties of `scripts/models.py` and compared with the committed one in
  `models/`. The machines are compared up to the names of their states
  (DTLS-Fuzzer's own `diff_hyps.sh` compares the files as text), and a
  difference prints the shortest input word that tells them apart.
- **Scanning.** [TLS-Scanner](https://github.com/tls-attacker/TLS-Scanner)
  with `-dtls` against the echo example; its report is an artifact, not a
  gate.

## Configurations

| name | SUT | version | authentication | alphabet |
| --- | --- | --- | --- | --- |
| `server_dtls13_cert_none` | server | DTLS 1.3 | no client certificate | `alphabets/server_dtls13.xml` |
| `server_dtls13_cert_nreq` | server | DTLS 1.3 | client certificate asked, optional | `alphabets/server_dtls13.xml` |
| `server_dtls13_cert_req` | server | DTLS 1.3 | client certificate required | `alphabets/server_dtls13.xml` |
| `server_dtls12_cert_none` | server | DTLS 1.2 | no client certificate | `alphabets/server_dtls12.xml` |
| `server_dtls12_cert_nreq` | server | DTLS 1.2 | client certificate asked, optional | `alphabets/server_dtls12.xml` |
| `server_dtls12_cert_req` | server | DTLS 1.2 | client certificate required | `alphabets/server_dtls12.xml` |
| `client_dtls13_cert` | client | DTLS 1.3 | the client has a certificate | `alphabets/client_dtls13.xml` |
| `client_dtls13_nocert` | client | DTLS 1.3 | the client has none | `alphabets/client_dtls13.xml` |
| `client_dtls12_cert` | client | DTLS 1.2 | the client has a certificate | `alphabets/client_dtls12.xml` |
| `client_dtls12_nocert` | client | DTLS 1.2 | the client has none | `alphabets/client_dtls12.xml` |

All use ECDHE on P-256 with ECDSA P-256 certificates (`keys/`), and
TLS_AES_128_GCM_SHA256 or TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.
TLS-Attacker has no X25519MLKEM768, so the groups are classical; dtls13
does no RSA, so the learner's certificates are ECDSA (DTLS-Fuzzer's
examples use RSA). The server always makes the cookie exchange
(`CookiePolicy::Always`). The DTLS 1.2 client's alphabet has no
HelloVerifyRequest (docs/DESIGN.md §9.6: the learner did not keep that
path).

## Files

- `args/`: DTLS-Fuzzer argument files, one per configuration. They take
  the variables `sut` (the `learning_sut` binary), `sl` (this directory),
  `port` (DTLS 1.3; DTLS 1.2 uses DTLS-Fuzzer's `sul.port`, one per
  thread) and `out` with `-D`.
- `alphabets/`: the inputs, adapted from DTLS-Fuzzer's examples (MIT).
- `configs/`: the learner's TLS-Attacker configurations, generated from
  `keys/` by `scripts/make_sul_configs.py`. DTLS 1.2 adds the extended
  master secret, which dtls13 requires.
- `keys/`: a test CA, a server and a client certificate, and their
  private keys. They are published on purpose and protect nothing.
- `patches/TLS-Attacker-v6.3.4-dtls13.patch`: two fixes to TLS-Attacker
  (with DTLS-Fuzzer's own patch). It took only the first handshake
  message of each record and dropped the rest; dtls13 packs a flight into
  as few records as fit, so the learner lost the server's certificate
  messages and Finished and could never finish a handshake. And a DTLS
  1.3 record in an epoch without keys (the learner's Finished before any
  ServerHello, then an ACK) threw an exception that ended the learning
  run. The patch is Apache-2.0, like TLS-Attacker.
- `patches/DTLS-Fuzzer-message-record-pairs.patch`: DTLS-Fuzzer paired
  received messages with records one to one; with several messages in a
  record it threw an exception that ended the learning of the DTLS 1.2
  client. MIT, like DTLS-Fuzzer.
- `tests/`: the full handshakes of each protocol and role (with and
  without the cookie exchange and a CertificateRequest), which the
  learner tries first (`SAMPLED_TESTS`): the paths have several silent
  inputs in a row (the DTLS 1.2 client answers only after ServerHello,
  Certificate, ServerKeyExchange and ServerHelloDone), too deep for random
  tests to find. `models.py check` also requires every learned model to
  complete them (those the configuration admits).
- `models/`: the learned models, the reference of the regression.
- `scripts/models.py`: `compare`, `check` and `summary` of models.

## Running it locally

Java 21 and Maven, then what the `dtls-fuzzer` job of the workflow does:
clone DTLS-Fuzzer at the pinned commit, clone TLS-Attacker v6.3.4, apply
DTLS-Fuzzer's patch and ours, `mvn install` both. Then, from the
repository root:

```sh
cargo build --release -p dtls13 --features client --example learning_sut
java -jar dtls-fuzzer/target/dtls-fuzzer.jar @state-learning/args/server_dtls13_cert_req \
    -Dsut=$PWD/target/release/examples/learning_sut -Dsl=$PWD/state-learning \
    -Dport=20000 -Dout=$PWD/output
python3 state-learning/scripts/models.py check output/server_dtls13_cert_req/learnedModel.dot \
    server_dtls13_cert_req state-learning/tests/server_dtls13
python3 state-learning/scripts/models.py compare state-learning/models/server_dtls13_cert_req.dot \
    output/server_dtls13_cert_req/learnedModel.dot
```

`-test "CLIENT_HELLO CLIENT_HELLO FINISHED APPLICATION"` runs one input
word instead of learning; `-ros` shows the SUT's log.

A change of dtls13's behaviour that the models see (an alert, an ACK,
a new state) fails the comparison: look at the word it prints, and if the
change is intended, replace the model with the learned one from the
workflow's artifact `learned-<configuration>`.

## Licences

DTLS-Fuzzer is MIT. Its learning library, ProtocolState-Fuzzer, is
GPL-3.0: DTLS-Fuzzer's Maven build fetches it as a jar, and it is only run
as a tool. Its source is not read, copied or linked here. TLS-Attacker and
TLS-Scanner are Apache-2.0. TLS-Anvil is not used (no clear licence).

## Results

See docs/DESIGN.md §9.6.
