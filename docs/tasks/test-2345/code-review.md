# Code review: TEST-2345

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #33 at head c10938cb43a0c1cc875b57bf5c7eaa4da1c9369a, by one agent. The instructions call for finder angles in the same context and no subagents, so no subagent work was replaced. The instructions that the forked run received carried the header of the high level; they were followed as written. The output held no local absolute path, so nothing was replaced and no backticks were added.

## Output

```json
[
  {
    "file": "crates/gateway/src/health.rs",
    "line": 81,
    "summary": "A target that accepts the TCP connection but stalls before or during the SSH handshake makes `ssh_reconnect` fail with `unreachable` after 10 seconds, not with `timeout` after its 20-second limit. `read::inspect` wraps the connect and handshake in `read::CONNECT_TIMEOUT` (10 s), which ends before `SSH_RECONNECT_TIMEOUT` (20 s); the test `ssh_reconnect_times_out_without_a_banner` passes only because it uses a 300 ms limit. Fix: say in the design (\"so a stalled call gives `timeout`\") and in the test comment that a stall in the connect phase gives `unreachable` with the production limit, or map that case to `timeout` if the fix flow needs the distinction.",
    "failure_scenario": "Production limit 20 s, target behind a firewall that accepts the TCP connection and never sends an SSH banner: after 10 s the outcome is {passed:false, reason:\"unreachable\", detail:\"no connection within 10 seconds\"}, while docs/designs/seawall.md says a stalled call gives `timeout`.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/health.rs",
    "line": 256,
    "summary": "The test `tcp_connect_fails_on_a_closed_port` can fail at random. It binds an ephemeral port, drops the listener and then connects to that port, so another test or process that binds the freed port in between makes the connect succeed. Fix: accept that rare race, or use a port that is known closed, for example by keeping a socket bound but not listening on it.",
    "failure_scenario": "Parallel `cargo test` run: another test binds 127.0.0.1:<the freed port> and listens before the connect, so `tcp_connect` passes and the assertion `reason == Some(\"connect_failed\")` fails.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/health.rs",
    "line": 56,
    "summary": "`Outcome::timeout` writes a wrong limit for a limit that is not a whole number of milliseconds. It prints `as_millis()`, which truncates, so a limit of 500 microseconds reads \"no result within 0 milliseconds\". No caller passes such a limit today: the production limits are whole seconds. Fix: none needed now; format sub-millisecond limits differently if a caller ever passes one.",
    "failure_scenario": "tcp_connect(&target, port, Duration::from_micros(500)) on a held connect gives detail \"no result within 0 milliseconds\".",
    "severity": "nit"
  }
]
```

## Triage

All three findings are `nit`. None is `important`, so none blocks.

1.  `crates/gateway/src/health.rs` line 81, a stall in the connect phase gives `unreachable`, not `timeout`: confirmed. `read::call` wraps `client::connect` (TCP connect and SSH handshake) in `CONNECT_TIMEOUT` of 10 seconds (`crates/gateway/src/read.rs` lines 19 to 20 and 250 to 268), which ends before the 20-second limit of `ssh_reconnect`. The check still fails, so the fix flow takes the same path; only the reason differs from the design text. The fix is a design wording decision, not a trivial one: moved to followups.md.
2.  `crates/gateway/src/health.rs` line 256, the closed-port test can race with another bind of the freed port: plausible and rare. The test ran green here (`cargo test -p gateway --bin seawall-gatewayd health`: 9 passed). Moved to followups.md.
3.  `crates/gateway/src/health.rs` line 56, sub-millisecond limits print as 0 milliseconds: no caller passes such a limit (`SSH_RECONNECT_TIMEOUT` is 20 seconds, `TCP_CONNECT_TIMEOUT` is 10 seconds, the tests use 300 milliseconds and 10 seconds). Moved to followups.md.

To fix: none. Contested: none.

Blocking issues: none
