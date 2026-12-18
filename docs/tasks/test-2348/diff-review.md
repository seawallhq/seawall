# Diff review: test-2348

## Round 1

Reviewed head: f7ba4415f8329c4ed1f64ec645d5dbe095304730

[✅ LGTM]

Checked against the checklist, the task requirements and the gateway code on the branch (crates/gateway/src/fix_flow.rs, crates/gateway/src/main.rs, crates/gateway/src/health.rs). The form checks in crates/cli/src/fix.rs match the responses the gateway builds (`Plan::json`, `Lines::response`, `health::Outcome::outputs`, `control`, `refuse`, `not_a_finding`). The exit codes, the card order, the JSON, the refusal lines and the timeouts match the checklist decisions. `cargo test -p cli` (88 passed), `cargo clippy -p cli --all-targets -- -D warnings`, `scripts/check_docs.py` and `scripts/check.sh` pass at f7ba4415. The writing audit covers both changed user-facing documents, with an entry for each of the three skills. The change adds no dependency.

[P3] crates/cli/src/fix.rs:165-170 and 273-279: `parse_plan` accepts a negative integer `guard_delay` (`d.is_i64()`), but `fix_card` reads it with `as_u64`. A plan with `"guard_delay": -1` and `reachability_affecting: true` passes the form check and prints `guard delay: none: the step cannot cut the tool's access`, which is the opposite of the plan's meaning. The gateway only sends a u64, so this cannot happen in practice. Fix: accept only `is_u64() || is_null()` and add `json!(-1)` to `bad_plan_forms`.

[P3] docs/agents.md, "seawall stop" (the connection-slot paragraph): the paragraph names only the 4-connection limit per user. The gateway also closes a connection when 64 connections are open in total (`MAX_CONNECTIONS` in crates/gateway/src/main.rs:63 and 1353), and `stop` then reports `gateway_unreachable` too. Fix: add one sentence about the 64-connection total.

[P3] docs/agents.md, "seawall fix plan" reason table: CUJ 4 (a human-only finding) now names `seawall fix plan`, and the gateway answers it with `not_reversible`. The command's table lists `stopped`, `target_busy` and `unknown_check` as example refusals but not `not_reversible`. Fix: add `not_reversible` (the check file is human-only, and a person must make the change) to the examples, or link the reason table of "The fix_plan operation".

### Triage

*   [P3] `parse_plan` accepts a negative `guard_delay`: PROPOSE FIX, in followups.md. Confirmed: crates/cli/src/fix.rs accepts `d.is_u64() || d.is_i64() || d.is_null()`, and `fix_card` reads the value with `as_u64`, so `-1` prints `guard delay: none`. The gateway sends only a u64, so the case cannot happen in practice. The round passed, so the fix waits for a later change.
*   [P3] docs/agents.md `seawall stop` names only the per-user limit: PROPOSE FIX, in followups.md. Confirmed: `MAX_CONNECTIONS` is 64 in crates/gateway/src/main.rs and the check at line 1353 closes a connection over either limit. The "seawall stop" paragraph names only the 4-connection limit. The limits section of docs/agents.md already names both.
*   [P3] docs/agents.md `seawall fix plan` refusal examples leave out `not_reversible`: PROPOSE FIX, in followups.md. Confirmed: the table row names `stopped`, `target_busy` and `unknown_check`, and the reason table of "The fix_plan operation" lists `not_reversible`.

Final verdict: LGTM
