# Code review: TEST-2346

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions run again at level medium on pull request #35 and its head, by this agent. The instructions came from the forked run's own prompt, which at this level opens with the line "high effort → 4 inline angles (bugs + conventions) → dedup (no verify) → ≤10 findings". Those instructions run every angle inline and start no subagents, so all four angles ran in this one agent. The output held no local absolute path, so no path was replaced and no backticks were added.

Reviewed head: 3548d186159bf40f3eff84779cce3cff780fc108

```json
[
  {
    "file": "crates/gateway/src/fix_flow.rs",
    "line": 515,
    "summary": "A plan can end `unknown`, and keep its target busy until a gateway restart, when the executor never ran it. The executor closes any connection over its limit of 8 at once, without reading the request or answering (`slots.take()` in crates/executor/src/main.rs). `SocketExecutor::send` then reads EOF, `read_response` gives \"the connection ended before a whole response\", the reply is `Reply::Lost` and `effect()` maps it to `Effect::Unknown`. Fix: keep the gateway from sending more than 8 executor requests at once (a counter in `Gateway` that refuses `fix_approve` and `fix_reverse` with a not-changed reason when full), or have the executor answer a `busy` reason listed in `NOT_CHANGED` before it closes.",
    "failure_scenario": "Three approvers (4 connections each on the gateway) run `fix_approve` on 9 different targets at once. The 9th `apply` connection is accepted and closed at once. The gateway writes an `outcome` line with state `unknown` and the plan state is `unknown`, though nothing was applied. `busy_for_plan` then refuses every `fix_plan` on that target with `target_busy` until the gateway restarts. A `confirm` dropped the same way ends a healthy plan `unknown`, and the guard timer then reverses a fix that passed its health checks.",
    "severity": "important"
  },
  {
    "file": "crates/gateway/src/main.rs",
    "line": 1253,
    "summary": "A local failure on the gateway is recorded as a failed health check of the target, and a fix that may be healthy is reversed. `LiveHealth::run` turns a tokio runtime build error into an `Outcome` with `passed: false` and reason `unreachable`; `fix_flow::approve` then writes the apply `failed` and sends `reverse`. Fix: give the local failure its own reason in the health outputs, so the record does not blame the target, or build the runtime before the apply and refuse the approval when that fails.",
    "failure_scenario": "The gateway is out of file descriptors or threads when the `apply` comes back ok. The runtime build fails, the health check reports `unreachable`, and the step is reversed. The record says the target was unreachable, which is false.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/fix_flow.rs",
    "line": 614,
    "summary": "The record can hold an `approval` line for a plan that is pending again, and a retry adds a second one. `approve` writes the `approval` line, then the `intent` line; when only the intent write fails, `not_sent` puts the plan back to pending and the approval line stays. Fix: write a line that marks the approval as not acted on, or check whether the design's write order should name this case.",
    "failure_scenario": "The approval write succeeds and the intent write fails (disk full). The response is `record_failed` and the plan is pending again. When the approver retries, the record holds two `approval` lines for one apply.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/fix_flow.rs",
    "line": 234,
    "summary": "The plan table only grows while the gateway runs. A pending plan that expires stays in the `HashMap` unless a `fix_approve` of that id removes it, and ended plans are never removed; `busy_for_plan` and `busy_for_reverse` scan every plan on each request. Fix: drop expired pending plans in `reserve` while the lock is held, and bound the ended plans.",
    "failure_scenario": "An operator agent runs `fix_plan` again and again on findings that nobody approves. Each plan expires but stays in memory, so memory and the scan cost grow until the gateway restarts.",
    "severity": "nit"
  }
]
```

## Triage

1.  **important**, `crates/gateway/src/fix_flow.rs:515`, executor over its connection limit: **fix**. Confirmed. In `crates/executor/src/main.rs`, `let Some(slot) = slots.take() else { drop(stream); continue; };` closes the 9th connection with no response, and `MAX_CONNECTIONS` is 8. The gateway serves up to 64 connections and 4 for each user, and `fix_approve` and `fix_reverse` hold one executor connection each for up to 180 seconds, so three approvers can reach 9. `SocketExecutor::send` cannot tell this EOF from an executor that died mid-mode, so mapping an EOF with no bytes to not-changed is not safe. The fix belongs on the gateway: count the executor requests in flight and refuse past 8 before anything is sent, or have the executor answer a reason in `NOT_CHANGED` before it closes.
2.  **nit**, `crates/gateway/src/main.rs:1253`, a runtime build failure recorded as `unreachable`: **follow-up**. The reverse it causes is the safe direction, and the trigger is resource exhaustion on the gateway. The fix changes the documented health reasons, so it is not trivial. Added to `followups.md`.
3.  **nit**, `crates/gateway/src/fix_flow.rs:614`, an approval line with no apply after it: **contest**. The design asks for this. docs/designs/seawall.md, `fix_approve` step 1: "An `approval` line ... An `intent` line ... When either write fails, the response is `record_failed`, the plan is pending again, and nothing goes to the executor". The record is append-only, so the line cannot be taken back. A second `approval` line after a retry records a real second approval, and only the `intent` line authorises the apply ("Write order").
4.  **nit**, `crates/gateway/src/fix_flow.rs:234`, the plan table grows: **follow-up, already recorded**. `followups.md` holds it from diff review round 1 ("the plan table ... keeps plans that ended ... and pending plans that expired"). No new entry.

Blocking issues: none
