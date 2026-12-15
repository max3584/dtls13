# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately**, not in a public issue, pull
request or discussion.

Use GitHub's private vulnerability reporting: on the repository's
**Security** tab, choose **Report a vulnerability**
(<https://github.com/max3584/dtls13/security/advisories/new>). Only the
maintainers see the report.

Please include what you can of:

- the affected version or commit, and the cargo features in use;
- what an attacker can do (for example: crash or hang a server, exhaust its
  memory, bypass authentication, read or forge records);
- the steps or input that reproduce it, such as a sequence of datagrams, a
  fuzz input, or a test.

## What to expect

This is a small project maintained on a best-effort basis; there is no
paid security team and no bug bounty. The aim is:

- to acknowledge a report within 7 days;
- to confirm or reject it, with a first assessment of its severity, within
  30 days;
- to release a fix and publish a GitHub security advisory (and a RustSec
  advisory for released versions) once a fix is available, crediting the
  reporter unless they ask not to be named.

Please give us a reasonable time to fix the problem before you disclose it;
we will agree on a date with you. If you do not hear back within 7 days,
please send a reminder on the same report.

## Supported versions

The crate is at 0.x on [crates.io](https://crates.io/crates/dtls13) (the
first release, 0.1.0, came out on 2026-12-15). Only the latest release gets
security fixes. Older 0.x releases are not patched: upgrade to the latest
one.

| Version | Supported |
|---|---|
| latest 0.x release (now 0.1.x) | yes |
| `main` | best effort |
| older 0.x releases | no |

## Scope

In scope: the code in this repository that ends up in the `dtls13` crate
(`crates/dtls13`), for example:

- memory unsafety, panics, unbounded allocation or unbounded loops caused
  by input from the network;
- protocol flaws: accepting what RFC 9147, RFC 6347 or the other
  specifications we implement require to be rejected, downgrades, broken
  authentication, replay, key or nonce reuse;
- leaks of secret material, including through errors, logs or timing in
  our own code;
- weaknesses of the stateless cookies (forging, amplification);
- wrong defaults that make a typical configuration insecure.

Out of scope here (please report them upstream instead):

- vulnerabilities in dependencies such as aws-lc-rs, AWS-LC or
  rustls-webpki; tell us too if dtls13 uses them in a way that makes the
  issue reachable;
- the test-only crates and tools: `dtls13-sim`, `interop/`, `fuzz/`, the
  examples, and features documented as not for production
  (`dangerous-keylog`, `tls13-prefix`);
- denial of service that needs more traffic than the work it causes on the
  server (plain flooding).
