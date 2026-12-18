# Follow-ups: TEST-2348

*   [P3] From diff review round 1: `parse_plan` in crates/cli/src/fix.rs accepts a negative integer `guard_delay`, but `fix_card` reads it with `as_u64`. A plan with `"guard_delay": -1` prints `guard delay: none`. Fix: accept only `is_u64() || is_null()` and add `json!(-1)` to `bad_plan_forms`.
*   [P3] From diff review round 1: docs/agents.md, "seawall stop", names only the 4-connection limit per user. The gateway also closes a connection when 64 connections are open in total, and `stop` then reports `gateway_unreachable`. Fix: add one sentence about the 64-connection total.
*   [P3] From diff review round 1: docs/agents.md, "seawall fix plan" refusal row, does not name `not_reversible`, which the gateway gives for a human-only finding (CUJ 4). Fix: add `not_reversible` to the examples, or link the reason table of "The fix_plan operation".
