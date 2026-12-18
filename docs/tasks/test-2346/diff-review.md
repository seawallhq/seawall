# Diff review: TEST-2346

## Round 1

Reviewed head: 79bfa7a43233871a65177e55d7aa7675222a2da1

[P1] crates/gateway/src/fix_flow.rs:716-735 (run_reverse, called from approve at 684-692). On the main CUJ 3 path the plan ends with a record claim that is false, and the target stays busy for no reason. Scenario: a plan with a guard delay (ssh_disable_password_login or firewall_restrict_port) is applied and shuts the tool out, so ssh_reconnect fails. No confirm goes out, so the helper's reverse timer is still armed. The executor's reverse cannot reach the target either and answers `unreachable` (or `host_key_mismatch`/`cannot_read`, or the socket connect fails). effect() maps all of these to NotChanged. The flow then writes outcome reverse `failed`, ends the plan `reverse_failed` and answers `"state":"reverse_failed"`. docs/agents.md and the design's plan-state list say this means "The step is still applied". But the guard timer on the target reverses the step by itself within guard_delay seconds. The design's CUJ 3 (docs/designs/seawall.md, "CUJ 3: A fix that can cut the tool's access", unchanged by this diff) says: "If the tool cannot reconnect within the delay stated in the plan, the target reverses the step without the tool. The record then holds an intent with outcome unknown until the tool next reaches the target and reads the helper's state." The approver is told the opposite of what happens, and the record keeps that claim. After the timer has run and removed the saved state, a later fix_reverse makes the helper exit 2 (`fail_reverse` "has no step file", helper/seawall-helper:1546-1547 and 1075-1077). That gives `mode_failed_changed` → `unknown`, so the target stays busy until the gateway restarts. Fix: when the plan has a guard delay and no confirm was sent (the failed-health-check path in `approve`), a reverse whose effect is not Done ends as outcome `unknown` and plan state `unknown`, as CUJ 3 says, because the armed timer can still reverse the step. Keep `reverse_failed` for a reverse whose timer is no longer armed: an `account_lock` plan, and any `fix_reverse` of an `applied` plan whose confirm passed. Update the plan-state table and the reverse mapping in docs/agents.md, the matching bullets in docs/designs/seawall.md ("Processes on the tool's machine", the fix_approve states), and the checklist. Add a unit test in fix_flow.rs: a guarded plan, a failed health check, a reverse answered with `unreachable` → outcome reverse `unknown` and plan `unknown`. Change `a_failed_reverse_keeps_the_plan_reversible` to use a plan with no timer (account_lock), or to show the new mapping.

[P3] docs/agents.md, the fix_approve refusal table: the `plan_not_pending` row says "The plan was approved before". The code (`Inner::pending`) gives this reason for any plan that is not pending, including a running or ended plan. Fix: "The plan is not pending: it was approved before, runs or has ended."

[P3] crates/gateway/src/fix_flow.rs:221-353 (Table): plans that ended (`applied`, `reversed`, `failed`) and pending plans that expired and were never approved stay in the HashMap until the gateway restarts. `busy_for_plan` and `busy_for_reverse` scan every plan on each request, so the table grows with use. Fix: drop an expired pending plan in `reserve`, or note the growth as a follow-up for the recover.rs or status task.

### Triage

*   [P1] run_reverse after a failed health check of a guarded plan: PROPOSE FIX, applied. Evidence: `approve` sends no `confirm` on this path, so the guard timer of the helper is still armed, and CUJ 3 of docs/designs/seawall.md says the record then holds outcome unknown. Fix: `run_reverse` takes `timer_armed`. `approve` passes `plan.guard_delay.is_some()` on the failed-health-check path, and `reverse` passes `false`. A reverse whose effect is not changed under an armed timer writes outcome reverse `unknown` and ends the plan `unknown`. New unit test `a_failed_reverse_under_an_armed_guard_timer_ends_unknown` (a guarded plan, a failed health check, a reverse answered `unreachable`). `a_failed_reverse_keeps_the_plan_reversible` now uses an `account_lock` plan. docs/agents.md (a new paragraph after the guard-timer paragraph of `fix_approve`, and the `reverse_failed` row), docs/designs/seawall.md ("Processes on the tool's machine", step 3 and the plan states of `fix_approve`) and the checklist follow.
*   [P3] docs/agents.md, the `plan_not_pending` row: PROPOSE FIX, applied, because the fix is trivial and clearly right (rule 13). The row now reads "The plan is not pending: it was approved before, it runs, or it has ended."
*   [P3] The plan table keeps ended and expired plans until a restart: PROPOSE FIX, deferred to followups.md for the `recover.rs` or status task.

Final verdict: findings 3

## Round 2

Reviewed head: 86999898c920ddc14fd2fe89f9c94485d87e81d0

[✅ LGTM]

[P3] crates/gateway/README.md:34 (the tests/gateway_tests.rs line). It lists the fix cases of gateway_tests.rs but leaves out `fix_plan_refusals` (config_invalid, not_in_scope, unknown_check, not_reversible, argument_not_in_file, and unknown_plan for fix_approve and fix_reverse). The design's "5." bullet for gateway_tests.rs names "the `fix_plan` refusals" as an M2 case. Fix: add "and the `fix_plan` refusals" to the last sentence of the line.

Notes (no finding): checked fix_flow.rs (plan table, reservation, expiry, busy rules, state mapping, the armed-timer reverse fix from round 1), the fix paths in main.rs (decide order, refusal order, corr on every fix line, guard delay taken from the plan), the new gateway_tests.rs cases against the four acceptance-criteria cases, and docs/agents.md, docs/designs/seawall.md, docs/install.md, crates/gateway/README.md, packaging/config.toml and scripts/tests/test_packaging.sh against the code. `cargo test -p gateway --locked` passes at the reviewed head (13 + 55 + 37 tests). The change adds no dependency. The writing audit covers each changed user-facing document with the three skills.

### Triage

*   [P3] crates/gateway/README.md, the tests/gateway_tests.rs line leaves out the `fix_plan` refusals: PROPOSE FIX, deferred to followups.md. Evidence: `fn fix_plan_refusals` is at crates/gateway/tests/gateway_tests.rs:1319, and the README line names every other fix case but not this one. The round passed, so the fix waits for a later change (rule 5).

Final verdict: LGTM

## Round 3 (fix-diff)

Reviewed head: 7ce81222337598c7a66e3c83a59d4ea160a0c75a

[✅ LGTM]

[P2] crates/gateway/src/fix_flow.rs:241-258 and crates/executor/src/main.rs:671-682 (slot release lags the gateway's count). `room_to_run` counts plans in state running, and a plan leaves that state in `set_state` right after its last `SocketExecutor::send` returns. The executor gives its slot back only when its `serve` thread reads EOF on that connection and drops `Slot`, which happens after the gateway has dropped the stream. So for a short window the gateway can count 7 runs while the executor still counts 8 connections. The same window exists inside one run between the apply connection and the `confirm` or `reverse` connection of the same plan. A new connection in that window gets `busy`. For an apply this is safe (`failed`, target as before). For a `confirm` it ends a healthy plan `unknown` and the guard timer reverses it, and for the reverse after a failed health check it ends `unknown`. The window is small (the new run first writes two record lines, and the health checks sit between apply and confirm), so this is not a blocker, but the design's sentence "Each run holds at most one executor connection at a time, so the gateway stays within the executor's limit of 8" (docs/designs/seawall.md:278) overstates the guarantee. Fix: since `busy` comes before any request is read and is safe to repeat, have `SocketExecutor::send` retry a `busy` response a few times after a short pause (for example 3 tries, 100 ms apart) before it returns it. Add a test with a fake executor that answers `busy` once.

[P3] crates/gateway/src/fix_flow.rs:1092-1118 (`at_most_eight_plans_run_at_once`). The test covers the table limit only. No test shows the end-to-end path where the executor answers `busy` to `apply` and the plan ends `failed` with the target free, though `executor_replies_map_to_effects` covers the mapping. Fix: optional. Add one fake-executor case in `approve` tests that answers `{"ok":false,"error":"busy","detail":null}` to the apply and asserts plan state `failed` and outcome state `failed`.

Notes (no finding): checked the `busy` answer of the executor (`refuse_busy` writes the refusal before any request is read, after the uid check, with the 1-second write timeout of `refuse_caller`), `NOT_CHANGED` and its length, `start_approve` and `start_reverse` (the first `pending` or `reversible` call keeps `unknown_plan`, `plan_expired` and `plan_not_pending` before `executor_busy`, and a refusal leaves the plan state as it was), that `SocketExecutor` is the only executor client in the gateway and is used only by `fix_approve` and `fix_reverse` after the move to running, the main.rs refusal path (the generic `refused(reason)` writes the `executor_busy` refusal line with `corr` the plan id), and docs/agents.md and docs/designs/seawall.md against the code. `cargo test -p gateway -p executor --locked` passes at the reviewed head (gateway 13 + 56 + 37, executor 11 + 14). The change adds no dependency. The checklist's writing audit records the docs/agents.md edit with the three skills.

### Triage

*   [P2] The executor frees a slot after the gateway's count of running plans drops, so a `confirm` or a reverse can get `busy` in a short window: PROPOSE FIX, deferred to followups.md. Evidence: `room_to_run` (crates/gateway/src/fix_flow.rs:253) counts plans in state running, and the executor's `Slot` (crates/executor/src/main.rs:586-588) is given back only on drop after EOF. The sentence at docs/designs/seawall.md:278 says the gateway stays within the limit. The round passed, so the retry of `busy` in `SocketExecutor::send`, its test and the design sentence wait for a later change (rule 5).
*   [P3] No end-to-end test of an apply answered `busy`: PROPOSE FIX, deferred to followups.md. Evidence: `at_most_eight_plans_run_at_once` (crates/gateway/src/fix_flow.rs:1093) covers the table limit only. The round passed (rule 5).

Final verdict: LGTM
