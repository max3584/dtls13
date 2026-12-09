# Changelog

All notable changes to `dtls13-sim` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
the rules in docs/DESIGN.md ("Library hygiene").

## Unreleased

### Added

- `Sim`: a deterministic, seeded network simulator for sans-I/O datagram
  endpoints (`Endpoint`), on simulated time. Per link: loss, an explicit
  drop list, duplication, delay and jitter (reordering), a path MTU that
  changes over time, corruption; an `Interceptor` and `Sim::inject` for
  forged datagrams. Every event goes into a `Trace` (with a digest, so a
  seed can be checked to replay exactly). `SimClock` gives simulated
  wall-clock time; `Rng` is the seeded generator.
