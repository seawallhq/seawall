# Follow-ups: TEST-2353

*   [P2] From diff review round 1: the module comment of `crates/cli/src/commands/init.rs` (lines 1-2) says `init` creates "the key pair of the gateway". `init` creates two key pairs: the read key of the gateway user and the write key of the executor user. Fix: write "the two key pairs (the gateway's read key and the executor's write key)".
*   [P3] From diff review round 1: the module comment of `crates/cli/src/gateway.rs` (lines 1-3) says it owns "the limits and timeouts of each request", and `crates/cli/README.md` line 8 says it "holds the time and size limits of a request". `gateway.rs` holds only `WRITE_TIMEOUT` and the `Limits` type, and each command's limits are in its own file under `crates/cli/src/commands/`. Fix: say so in both places.
