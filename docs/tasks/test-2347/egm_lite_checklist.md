# Checklist: M2-D gateway recovery, stop and resume

Macro task: 01a28a4e-2185-761d-898f-b9773cd54263
Task id: test-2347
Branch: task/test-2347
Review baseline: 3f92b2ab5fd45ee6cc0cbe395636fec82b5fe5f8
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "The helper" (saved state, timer, the `reverse` of a plan), "Closed lists" (the fact `pending`), "Processes on the tool's machine" (the gateway service bullet, Roles, Messages, `fix_approve`, `fix_reverse`, Stop, "One plan per target at a time"), "Record" (kinds and states, fix lines, write order, unfinished actions), "Detailed Implementation Plan", "3. `crates/evidence/` (M0)", "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)" and "10. `docs/`"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2-C TEST-2346 is on `main` at 3f92b2a), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency), "Lessons from earlier repositories" (tests stay away from real servers and the user's SSH keys)

## Goal

Add `crates/gateway/src/recover.rs` and the gateway operations `stop` and `resume`. At start, the gateway finds each fix action with an intent and no outcome in the record, reads the helper's fact `pending` on its target and writes an outcome. `stop` makes the gateway refuse new plans and finish no further steps of running ones. `resume`, by an approver, clears it.

## Dependency

M2-C (TEST-2346, the fix flow, commit 3f92b2a) is on `main`. The branch starts at 3f92b2a, the review baseline. No code of an unmerged task is needed.

## Decisions

*   **A record kind for stop and resume.** Every request writes at least one record line, and no kind of the closed list fits a stop: `intent` is the kind that recovery looks for, and `approval` means an approved plan. A new kind `control` (no state) carries the lines of `stop` and `resume`, with action `stop` or `resume`. It changes `crates/evidence`, `scripts/verify_chain.py`, `docs/evidence-schema.md` and the kinds table of the design.
*   **The stop lasts over a restart.** The packaged unit has `Restart=on-failure`, so a stop that lived only in memory ends with a crash. At start, the last `control` line of the record decides whether the gateway starts stopped. No other file holds the state.
*   **The unsettled plans.** Recovery reads the whole record with `evidence::read_chain` and groups the fix lines (kinds `intent` and `outcome`, actions `apply` and `reverse`) by `corr`, the plan id. A plan is unsettled when its last fix line is an `intent` (an interrupted apply, confirm or reverse: `confirm` runs between the apply intent and its outcome, so it has no intent of its own) or an `outcome` with state `unknown` (an earlier run, or an earlier recovery, did not settle it). The action of that last line is the action to resolve. A plan whose last fix line is an `outcome` with action `apply` and state `failed` whose `outputs.apply` is an executor response with `ok` true (the apply succeeded and a health check failed, so `approve` was about to reverse it) is also unsettled, with action to resolve `reverse`: the gateway stopped after that line and before the reverse intent, or both reverse lines failed to write and the reverse still ran. An `outcome` apply `failed` with no `ok` apply in its `outputs` (a refused apply, or a stop before the apply) is settled. An `intent` with no outcome that a later `intent` of the same plan follows is not resolved again: the flow went on, and only the write of its outcome failed.
*   **The resolution.** For each target with an unsettled plan or a `reverse_failed` plan (below), the gateway runs the gate of `scope_check` as `seawall-read` and then `inspect pending`, once for each target, one target after the other, with the timeouts of a read. Then it writes one `outcome` line for each unsettled plan of the target, action the action to resolve, `corr` the plan id:
    *   The scope file is invalid, the target is not in scope, the read key is invalid, the gate fails or `pending` cannot be read: state `unknown`, with the reason.
    *   `pending` lists the plan id: state `unknown`. The target holds a saved state or an armed timer of the plan, so the step is applied or can be, and a timer can still reverse it.
    *   `pending` does not list the plan id: `failed` for an apply (no saved state: the step is not applied, or the timer reversed it) and `reversed` for a reverse (the saved state is gone).
    *   The `outputs` are `{"plan_id","recovered":true,"pending":[<ids>] or null,"reason":<reason or null>}`. `inputs` are `{"op":"recover"}`, because no caller exists.
*   **Restored plans.** A plan that recovery leaves `unknown` goes back into the plan table in plan state `unknown`, from the plan in the `outputs` of its apply intent (both intent lines of a plan hold `plan.json()`) and the `target` field of that line, with `Plan::from_json(target, &outputs)`. `expires` is restored as 0, because a plan in state `unknown` or `reverse_failed` never expires, so no RFC 3339 parser is needed. So its target stays busy, as "Unfinished actions" asks. A plan whose last fix line is an `outcome` with action `reverse` and state `failed` is settled at start by the same read of `pending` on its target, not restored blind: if `pending` lists the plan id, or the read fails, it goes back in plan state `reverse_failed` and no line is written, so a restart does not free a target whose step is still applied. If `pending` does not list it, the gateway writes one `outcome` line, action `reverse`, state `reversed`, with the recovered `outputs` above, and the target is free. So an operator who removed the saved state by hand frees the target with a restart. A plan whose `outputs` do not parse is not restored: the outcome is still written, and the gateway logs one line to standard error. Plans in other states stay lost at a restart, as today. A plan that really ended `applied` but lost its outcome line (a crash after `confirm`, or a lost reply to a `confirm` that ran) keeps its saved state, because the state stays after `confirm` ("The helper"), so `pending` lists it at every start and it is restored `unknown` each time. The way out is `fix_reverse`, then a new `fix_plan` and `fix_approve`. docs/agents.md and the design ("Unfinished actions") say so. A helper fact that tells an armed timer from a confirmed saved state is a follow-up.
*   **`fix_reverse` accepts plan state `unknown`.** Without it, a target whose plan ended `unknown` and holds a saved state with no timer (`account_lock`) stays busy for good, because every restart reads the same `pending`. The apply intent authorises the reverse of its plan ("Write order"), and the helper's `reverse` restores only a saved state and exits 1 when there is none ("no applied step", which the executor reports as `mode_failed`). A plan can end `unknown` with no saved state on the target (a lost reply to an `apply` that never ran, or a failed `confirm` that the timer then reversed), so a reverse of a plan in state `unknown` that changes nothing ends `unknown` (outcome state `unknown`), as a reverse with the timer armed does, and not `reverse_failed`: the next start reads `pending` and settles it. `run_reverse` gets that as its `timer_armed` argument (`timer_armed` or the plan was `unknown`). `plan_not_applied` then means a state other than `applied`, `reverse_failed` and `unknown`.
*   **Start order.** Lock the record folder, open the writer, read the record, set the stop state, run the recovery and write its lines, then bind the socket. No request can run before recovery ends, so it needs no lock of the plan table beyond the table's own. A record that cannot be read (also a broken chain or a malformed line), or a recovery line that cannot be written, ends the start with code 1 and a message: a gateway that starts anyway forgets the unfinished actions. This is intended. systemd restarts it every 5 seconds, and it fails again until a person acts. The journal shows `seawall-gatewayd: cannot read the record: <error>`. docs/agents.md and the design say so and how to recover: run `seawall evidence verify` to find the damaged line, move the damaged record folder aside (keep it, anchor it first when it can still be anchored), and start the gateway on a new record folder, after checking each target's `pending` by hand.
*   **What stop refuses.** While stopped, `fix_plan` and `fix_approve` are refused with `stopped`, the first refusal of each. The move of a plan to running checks the flag again under the lock of the plan table, where the flag lives, and so does `Reservation::insert`: a `stop` that arrives while a `fix_plan` runs its gate and check makes the insert refuse with `stopped`, and the gateway writes the refusal line, so no pending plan is made while stopped. `fix_reverse` is not refused, and a running plan still runs its reverse after a failed health check: a reverse restores a state in which the tool was connected ("The helper"), which is what a stop is for. `scope_check` and `check` are not refused: they change nothing.
*   **What stop ends in a running plan.** `fix_flow::approve` reads the flag before it sends `apply`, before each health check and before `confirm`. When it is set:
    *   Before `apply`: nothing goes to the executor. One `outcome` line, action `apply`, state `failed`, `outputs.stopped` true. The plan ends `failed`.
    *   After an `ok` apply: no further health check and no `confirm`. One `outcome` line, action `apply`, state `unknown`, `outputs.stopped` true, with the health checks that ran. With a guard delay, the timer on the target reverses the step. The plan ends `unknown`, its target stays busy, and an approver can reverse it after `resume`.
*   **The operations.** `stop` (operator and approver) and `resume` (approver only, as the role table has it) take no field. Each writes one `control` line with action `stop` or `resume`, `inputs` `{"op":"stop"}` or `{"op":"resume"}`, `target` null, `corr` null and `outputs` `{"stopped":<bool after the request>,"was_stopped":<bool before>}`, then sets the flag. One lock only for control is held from the write of the line through the flag change, so two concurrent requests cannot write their lines in one order and set the flag in the other. A `fix_approve` that starts meanwhile still sees the flag through `start_approve`. A `stop` of a stopped gateway and a `resume` of a running one are answered `ok` and recorded. The response is `{"ok":true,"stopped":<bool>,"fingerprint"}`. A failed write is `record_failed` and does not change the flag.

## Change targets

- [x] [crates/evidence/src/event.rs](../../../crates/evidence/src/event.rs) (modify): `Kind::Control`, name `control`, no state. Its unit tests cover the name, `from_name` and that `control` allows only a null state.
- [x] [scripts/verify_chain.py](../../../scripts/verify_chain.py) (modify): `"control": {None}` in `STATES`. scripts/tests/test_verify_chain.sh gets two cases: a record with a `control` line of state null passes, and a `control` line with a non-null state fails.
- [x] crates/gateway/src/recover.rs (create): the scan of the record into the unsettled plans, the restored plans and the stop state, and the map from the read of `pending` to an outcome state, against a trait for the read, so the unit tests fake it. A module comment names the design sections. Unit tests:
    *   The scan: an apply intent with no outcome, a reverse intent with no outcome, an outcome `unknown`, a settled plan (`applied`, `reversed`, `failed`), an apply intent whose outcome write failed and that a reverse intent and outcome follow (not resolved), an outcome reverse `failed` (settled by the read of `pending`), an outcome apply `failed` with an `ok` apply in its `outputs` and no later reverse line (unsettled, action `reverse`), an outcome apply `failed` with a refused apply or `outputs.stopped` (settled), and lines of other kinds and of no `corr`.
    *   The stop state: no `control` line, a `stop`, a `stop` then a `resume`.
    *   The map: an unreachable target gives `unknown` with the reason. A plan id in `pending` gives `unknown`. A plan id not in `pending` gives `failed` for an apply and `reversed` for a reverse. `none` lists no plan id. Two plans of one target read `pending` once. A `reverse_failed` plan whose plan id `pending` does not list gives an outcome `reversed`. One that `pending` lists, or whose read fails, is restored `reverse_failed` and writes no line.
    *   A plan restored from the outputs of its apply intent equals the plan of the flow, with `expires` 0 and the target from the line (`Plan::json` round trip). Outputs that do not parse restore nothing.
- [x] [crates/gateway/src/fix_flow.rs](../../../crates/gateway/src/fix_flow.rs) (modify): the stop flag in `Inner`, with `Table::stop`, `Table::resume` and `Table::stopped`. `start_approve` refuses `stopped`. `Reservation::insert` checks the flag under the table lock and returns a `stopped` refusal instead of inserting. `Table::restore` inserts a recovered plan. `Plan::from_json(target, &outputs)`: the inverse of `Plan::json`, with the target from the line's `target` field and `expires` 0. `approve` reads the flag at the three points above. `check_reverse` and `start_reverse` accept `unknown`. The module comment names stop and recovery. Unit tests: a stop before the apply sends nothing and ends `failed`. A stop after the apply (the fake executor sets the flag on `apply`) runs no health check and no `confirm` and ends `unknown` with the target busy. A stop after a failed health check still reverses. `start_approve` refuses `stopped` and leaves the plan pending. `Reservation::insert` after a stop refuses `stopped` and inserts no plan. `fix_reverse` of a plan in state `unknown` sends `reverse` and can end `reversed`, which frees the target. A `fix_reverse` of a plan in state `unknown` whose `reverse` gets `mode_failed` ends `unknown` (outcome state `unknown`), not `reverse_failed`.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): `mod recover;`, the start order above, `stop` and `resume` in `decide` and their verdicts, the `stopped` refusal of `fix_plan` and `fix_approve`, a `control` line writer, and the lock for control held from that write through the flag change. The module comment names the seven built operations and the recovery at start. The unit test `refusal_reasons_come_in_order` covers `stop` and `resume`.
- [x] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify), against the test SSH server and the fake executor that exist:
    *   Stop then resume: an operator's `stop` writes a `control` line. `fix_plan` is refused `stopped` and writes a `refusal` line. A restart of the gateway on the same record is still stopped. An approver's `resume` writes a `control` line, and `fix_plan` makes a plan again.
    *   Resume by an operator: refused `not_allowed`, recorded, and the gateway stays stopped.
    *   An unfinished action found at start: the test writes an apply intent with no outcome into a record with `evidence::Writer` and starts the gateway. With `pending` answering the plan id, the gateway writes an `outcome` line, action `apply`, state `unknown`, `corr` the plan id, before its socket answers, and `fix_plan` of the target gets `target_busy`. With `pending` answering `none`, the outcome is `failed` and the target is free. A target that is not reachable gives `unknown`. The chain still verifies.
- [x] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify): `recover.rs` in the files, the recovery at start and the new test cases.
- [x] [docs/agents.md](../../../docs/agents.md) (modify): `stop` and `resume` built in the table of operations and in "What an agent can do" (an agent never resumes), a section for each, the `stopped` refusal of `fix_plan` and `fix_approve`, what a stop does to a running plan, `fix_reverse` of a plan in state `unknown`, the recovery at start with its outcome lines (also an interrupted reverse after a failed health check), and that a plan that ended `applied` but lost its outcome line stays busy at every start until `fix_reverse`, then a new `fix_plan` and `fix_approve`. Also the lines that say otherwise today: "The gateway refuses the operations `status`, `retest`, `stop` and `evidence_export` with `not_available`" in "What an agent can do", the `stop` and `resume` rows of the operations table (`not_available`), and "The gateway keeps plans in memory: a restart loses every plan" in the `fix_plan` section, which then describes the restored `unknown` and `reverse_failed` plans. And a start that fails on a record that cannot be read: what the journal shows and how to recover.
- [x] [docs/evidence-schema.md](../../../docs/evidence-schema.md) (modify): the kind `control`, its actions and its `inputs`, `target` and `corr`, and the recovered `outcome` lines.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify): the Stop bullet with the decisions above, `stopped` in the `fix_plan` and `fix_approve` refusals, `fix_reverse` accepting `unknown`, the kinds table with `control`, `fix_reverse` of an `unknown` plan that changes nothing ending `unknown`, "Unfinished actions" with the map, the outcome apply `failed` after an `ok` apply resolved as a reverse, the `applied` plan that lost its outcome and its way out, the restored plans (the read of `pending` for `reverse_failed` plans) and the start order with the failed start on a record that cannot be read, "5." for `recover.rs` and the `gateway_tests.rs` cases.
- [x] Writing audit (rule 18) of crates/gateway/README.md, docs/agents.md and docs/evidence-schema.md, recorded under "## Writing audit".
- [x] Checks: `cargo fmt`, `cargo clippy -p gateway -p evidence --all-targets -- -D warnings`, `cargo test -p gateway -p evidence`, `scripts/check_docs.py`, and `scripts/check.sh` before the diff review.

## Test plan

*   `cargo test -p evidence`: the `control` kind.
*   `cargo test -p gateway`: the unit tests of `recover.rs` and `fix_flow.rs` above, and the three cases of `gateway_tests.rs`. The tests use temporary folders, the test SSH server on a local port, a fake executor on a Unix socket and generated keys, never a real server or an SSH key of the user.
*   scripts/tests/test_verify_chain.sh: a `control` line of state null passes, one with a non-null state fails.
*   `scripts/check.sh` before the diff review.

## Pre-review exclusions

*   No `seawall stop` and `seawall resume` commands: the CLI commands of M2 are a later task. docs/agents.md lists `stop` and `resume` as operations of the gateway socket.
*   No recovery of plans that ended `applied`, and no restore of pending plans: a restart still loses them, as the design says today.
*   No recovery while the gateway runs: a plan that ends `unknown` during a run stays busy until `fix_reverse` or the next start.
*   Recovery reads `pending` and writes outcomes only. It sends nothing to the executor, also for a plan whose apply intent authorises a reverse.
*   No range run: the M2 range test is a later task.
*   No new external dependency.

## Writing audit

*   crates/gateway/README.md
    *   better-writing: four new sentences over 22 words (the start sequence, the exit codes, the recover.rs file entry, the stop test cases). Each was split in two.
    *   no-ai-slop: detect found no pattern in the new text. No edit.
    *   humanizer: no finding.
*   docs/agents.md
    *   better-writing: one banned modal (check_docs) and six sentences over the limit (the page intro, the second `stopped` check of `fix_approve`, the outcome-after-an-ok-apply bullet, the read of `pending` per target, the read-failure table cell, the `reverse_failed` restore). The modal became the simple present, and each long sentence was split or shortened.
    *   no-ai-slop: detect found one binary contrast, "ends `unknown` ... and not `reverse_failed`" in "The fix_reverse operation". Edit: the sentence now states only what happens, "leaves the plan `unknown`".
    *   humanizer: no finding.
    *   Code-review fix (the resume write failure sentence): better-writing found the new 14-word sentence within the limit, with no banned modal. no-ai-slop detect found no pattern. humanizer found no finding. No further edit.
*   docs/evidence-schema.md
    *   better-writing: two banned modals (check_docs) and one sentence over the limit in "Recovered outcome lines". The modals became "the read failed", and the sentence was split.
    *   no-ai-slop: detect found no pattern in the new text. No edit.
    *   humanizer: no finding.

Spec review: required

## Code-review fixes

*   [nit] docs/agents.md, "The resume operation": a failed resume write said "the gateway stays stopped". It now says "the response is `record_failed` and the stop state does not change", as `Gateway::control` and the design do. Fixed.
*   [nit] crates/gateway/src/recover.rs:261, an unparsed `reverse_failed` plan: a follow-up in followups.md, not fixed here.

## Handoff

*   Step done: code-review fixes. The one finding marked to fix (docs/agents.md resume sentence) is fixed.
*   Last reviewed head: e61e66cb0937fffa81d94440cde9495e32358ebe. The fixes diff is in diff-round-2.diff of the runner scratchpad.
*   Next step: diff review round 2 of the code-review fixes.
*   Files to read: docs/tasks/test-2347/code-review.md, "## Code-review fixes" in this checklist.

## Known risks

*   [P1] From spec review round 2: an interrupted reverse after a failed health check (last fix line an `outcome` apply `failed` with an `ok` apply) must be resolved as a reverse at start. The fix is in the checklist ("The unsettled plans" and the recover.rs scan tests) and had no further spec round. The diff reviewer checks it against the code.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
