# Tests of dtls13-sim

| Test | What it checks |
|---|---|
| `sim.rs` | A perfect link delivers everything in order; delay is added to each datagram; loss rates within 2 % of their probability over 10,000 datagrams; the drop list drops exactly its indices; duplication delivers a second copy; jitter reorders without losing; datagrams over the MTU are dropped, and MTU changes apply at their time; corruption flips exactly one bit; the interceptor and `inject` add datagrams; one seed replays the same trace and another does not; timers fire at their instant and `SimClock` follows; `run_until` stops on its condition, when idle and at its limit; the random helpers stay in range |

The simulator's main user is the handshake of `dtls13`
(`crates/dtls13/tests/handshake/simulation.rs` and the other simulation
tests there).
