# Checklist: M2-C gateway fix flow

Macro task: 01a28a4e-1f66-70b6-b8a4-7eff51f6af08
Task id: test-2346
Branch: task/test-2346
Review baseline: 4effa39fec2e9f9cca94c7eff6a8cb7eb8d71da6
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 2: Approve and apply a reversible fix", "CUJ 3: A fix that can cut the tool's access", "Closed lists" (the Step types and Health types bullets), "Check files" (the plan of a finding and the class table), "Processes on the tool's machine" (the gateway service bullet, the executor service bullet with its requests, responses and reasons, Roles, Messages, "One plan per target at a time"), "Record" (kinds and states, write order), "Detailed Implementation Plan", "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)" and "8. `packaging/`" (the `config.toml` bullet)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2-A TEST-2344 and M2-B TEST-2345 are on `main`), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency), "Lessons from earlier repositories" (tests stay away from real servers and the user's SSH keys)

## Goal

Add `crates/gateway/src/fix_flow.rs` and the gateway operations `fix_plan`, `fix_approve` and `fix_reverse`. `fix_plan` builds a plan from a finding with `checks::CheckFile::plan` and keeps it for approval. `fix_approve` writes the approval and the intent, sends the plan to the executor, runs the health checks, writes the outcome and reverses on a failed health check. `fix_reverse` reverses an applied plan.

## Dependency

M2-A (TEST-2344, the executor `seawall-executord`, commit 4effa39) and M2-B (TEST-2345, `health.rs`, commit cb625df) are on `main`. The branch starts at 4effa39, the review baseline. No code of an unmerged task is needed.

## Decisions

*   A finding is named by target, check id and argument. `fix_plan` does not look a finding up in the record by fingerprint. It runs the gate and the one check file on the one target again, as `check` does, and writes the same lines. So the plan comes from a current finding, and its record line is an honest `check` line (kind `check`, action `fix_plan`). The record needs no new kind: the `evidence` crate, `scripts/verify_chain.py` and `docs/evidence-schema.md` do not change.
*   Plans live in memory in the gateway, in one `Mutex` table. A restart loses them: a pending plan needs a new `fix_plan`, and the unfinished actions at start belong to `recover.rs`, a later task.
*   The gateway reads `guard_delay_seconds` and `plan_expiry_seconds` from the configuration file at each `fix_plan`, as it reads the scope file at each request. The plan keeps the guard delay and the expiry of that read. `fix_approve` does not read the file: the approver approves the plan's values, and `apply` carries the plan's `guard_delay`. A missing or invalid file is a refusal, not a failed start, so the existing tests and the packaged unit need no new argument.
*   "From an allowed address" is not checked before apply. The gateway cannot know the address that the target sees: behind NAT, such as the user-mode network of the range (the target sees `10.0.2.2`, the gateway's local address is `127.0.0.1`), its local address is another one. The health checks `ssh_reconnect` and `tcp_connect` after the apply, the guard delay and the reverse on a failed health check cover a firewall step that shuts the tool out. The design's sentence in "Closed lists" changes to say so.

## The operations

*   Arguments of `seawall-gatewayd`: `--config <file>` (default `/etc/seawall/config.toml`) and `--executor-socket <path>` (default `/run/seawall-executor/executor.sock`), both optional, in `parse_args` with the existing rules (unknown, repeated or valueless argument refused). The packaged unit passes neither, because the defaults are the packaged paths.
*   Configuration file: TOML of at most 64 KiB. `guard_delay_seconds` (integer 30 to 3600, the executor's range) and `plan_expiry_seconds` (integer 1 to 604800) are required. `record_dir` and `record_file_bytes` of [packaging/config.toml](../../../packaging/config.toml) are allowed and ignored. Any other key, a missing key or a value out of range makes the file invalid: refusal `config_invalid` with the error text in `outputs.detail`.
*   `decide` checks the fields after `not_allowed`, as `malformed_request`: `fix_plan` needs `target` and `check` strings and an optional `argument` that is a string or `null`. `fix_approve` and `fix_reverse` need a `plan_id` string. The other operations stay `not_available`.
*   Every fix line has `corr` set to the plan id, once the plan id exists. Lines keep component `gateway`, the caller and the request in `inputs`.
*   **`fix_plan`** (operator and approver). Refusals, each one `refusal` line, in this order, before any connection: `config_invalid`, `scope_file_invalid`, `not_in_scope`, `unknown_check` (no built-in check file with that id), `not_reversible` (a human-only file), `argument_not_in_file` (`plan(argument)` is `None`), `target_busy` (the target has a plan that is pending and not expired, running, in plan state `reverse_failed`, or ended with outcome `unknown`). The target is then reserved in the plan table, under its mutex, so that two concurrent `fix_plan` of one target cannot both pass. The gateway loads the read key, runs the gate and the check file on the target with no lock held, and writes the lines that `check` writes, with action `fix_plan`.
    *   When the result for the argument is `finding`: the plan id is `p` and 16 lower-case hex digits from 8 bytes of `/dev/urandom` (it matches the helper's `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`). The check line's `outputs` gain `plan`: `{"plan_id","check","argument","step","params","reachability_affecting","guard_delay","health":[{"health","argument"}...],"expires"}`. `guard_delay` is the configured value for a reachability-affecting step and `null` for `account_lock`. `expires` is RFC 3339 UTC. The response is `{"ok":true,"plan":{...},"lines":[...],"fingerprint"}` with `lines` in the form of `check`.
    *   Otherwise (a gate refusal, a failed gate, a `clean` or `check_failed` result): the reservation is dropped, no plan exists, and the response is `{"ok":false,"error":"not_a_finding","lines":[...],"fingerprint"}` with the lines written. A failed record write is `record_failed` and drops the reservation.
*   **`fix_approve`** (approver only, the role table already refuses an operator with `not_allowed`). Refusals, each one `refusal` line with `corr` the plan id: `unknown_plan`, `plan_expired` (the plan is removed and the target is free), `plan_not_pending` (approved before, running or ended), `scope_file_invalid`, `not_in_scope`, `read_key_invalid`. The first three are checked under the mutex, the next three with no lock held. Only after all six pass does the plan move from pending to running, under the mutex, which checks again that it is pending and not expired. So a refusal leaves the plan pending, and a second `fix_approve` of the same plan gets `plan_not_pending`. Then, in this order:
    1.  An `approval` line, `outputs` the plan. A failed write: response `record_failed`, the plan goes back to pending, nothing is sent.
    2.  An `intent` line, action `apply`, `outputs` the plan. A failed write: response `record_failed`, the plan goes back to pending, nothing is sent to the executor (Record, "Write order").
    3.  `apply` to the executor with the plan's `step`, `params` and `guard_delay`.
    4.  On an `ok` apply, the health checks in the order of the file, with `health::SSH_RECONNECT_TIMEOUT` and `health::TCP_CONNECT_TIMEOUT`, the scope's target and the read key. They stop at the first one that fails, and the response lists only the checks that ran. The guard timer on the target starts before the `apply` response comes back, and the checks (up to 20 + 10 seconds for `management-port-public`) and the `confirm` request (up to 10 + 30 seconds of executor connect and gate before its mode) can take longer than a short guard delay. Then the target reverses the step by itself, `confirm` fails, and the plan ends `unknown` (step 5), which keeps the target busy. The configuration check does not prevent this: a short guard delay is the owner's choice.
    *   An apply that is not `ok` (mapped to `failed` or `unknown` below) writes one `outcome` line, action `apply`, with that state. It runs no health check, sends no `confirm` and no `reverse`, and the plan ends in that state.
    5.  All health checks pass: `confirm` when the plan has a guard delay, and none for `account_lock`. Then an `outcome` line, action `apply`, state `applied`, or `unknown` when `confirm` fails (the timer on the target can still reverse the step).
    6.  A health check fails: an `outcome` line, action `apply`, state `failed`, then an `intent` line, action `reverse`, then `reverse` to the executor, then an `outcome` line, action `reverse`. The reverse runs even when the reverse intent write fails, because the apply intent authorises it (Record, "Write order"). No `confirm` is sent.
    *   Executor results map to outcome states: `ok` gives `applied` (apply) or `reversed` (reverse). A failed connect to the executor socket, a refusal before the mode, `mode_failed` and `helper_refused` give `failed`: the target is as before the request. For an apply, the step is not applied. For a reverse, the step is still applied. `mode_failed_changed`, `no_result`, a lost connection or a timeout after the request was sent, and a response of another form give `unknown`. An `outcome` line's `outputs` hold the plan id, the executor responses and the health `outputs` of `health::Outcome::outputs`.
    *   The plan ends in one of five plan states: `applied`, `reversed`, `failed` (an apply that ended `failed`: the step is not applied), `reverse_failed` (a reverse that ended `failed` with no guard timer armed, in `fix_approve` after a failed health check of a plan with no guard delay or in `fix_reverse`: the step is still applied. After a failed health check of a plan with a guard delay no `confirm` went out, so a reverse that changed nothing is written `unknown` and ends the plan `unknown`, as CUJ 3 says) or `unknown`. `reverse_failed` is a plan state only: its `outcome` line has action `reverse` and state `failed`, from the closed list of the Record section. `reverse_failed` keeps the target busy and the plan reversible by `fix_reverse`. `unknown` keeps the target busy until `recover.rs` (a later task) settles it. `applied`, `reversed` and `failed` free the target. The response is `{"ok":true,"plan_id","target","state":<plan state>,"health":[...],"fingerprint"}`, so a `reverse_failed` end is named in the response, or `{"ok":false,"error":"record_failed","plan_id","state":<plan state>}` when any write after the intent failed, with the flow finished, so the approver learns the end state. The missing record line is the one that failed.
*   **`fix_reverse`** (approver only). Refusals: `unknown_plan`, `plan_not_applied` (the plan state is not `applied` or `reverse_failed`, which includes a plan that is running), `target_busy` (another plan of the target is pending or running), `scope_file_invalid`, `not_in_scope`. After they pass, the plan moves to running under the mutex, which checks again that its state is `applied` or `reverse_failed`. So `target_busy` in `fix_plan` covers a running reverse, and a second `fix_reverse` of the same plan gets `plan_not_applied`. Then an `intent` line, action `reverse` (a failed write: `record_failed`, and the reverse still runs, as above), `reverse` to the executor, and an `outcome` line, action `reverse`, with the state mapping above. The plan ends `reversed`, `reverse_failed` or `unknown`. The response is the one of `fix_approve` without `health`.
*   Executor client: `std::os::unix::net::UnixStream`, one connection per request, one JSON line out and one in, write timeout 60 seconds, read timeout 180 seconds (the executor's connect 10, gate 30 and mode 90 seconds, plus margin). A response line over 64 KiB is a response of another form.
*   `fix_flow.rs` holds the plan table, the configuration, the state mapping and the run of a plan against two traits, one for the executor and one for the health checks, plus a write callback. So its unit tests can fail one chosen record write and fake the executor and the health checks. `main.rs` keeps the socket, `decide`, the role and the record writer, and calls `fix_flow`.

## Change targets

- [x] crates/gateway/src/fix_flow.rs (create): the configuration file, the plan table with reservation, expiry and busy targets, the plan id, the executor client, the state mapping and the run of `fix_approve` and `fix_reverse`, as above, with a module comment that names the design sections. Unit tests:
    *   The configuration: the packaged [packaging/config.toml](../../../packaging/config.toml) parses. A missing key, an unknown key and a guard delay of 29 and 3601 are invalid.
    *   The plan table: a second plan of a busy target is refused. An expired plan frees its target and gives `plan_expired`. A plan that ended `unknown` keeps its target busy, and one that ended `applied`, `reversed` or `failed` frees it. Two `fix_approve` of one plan: the second gets `plan_not_pending`. A refusal after the move checks (`scope_file_invalid` and the others) leaves the plan pending. Two `fix_reverse` of one applied plan: the second gets `plan_not_applied`, and while the first runs, `fix_plan` of the target gets `target_busy`.
    *   The plan id has the helper's form.
    *   A failed intent write (the approval write passes) sends nothing to the executor, and the plan is pending again. This is the test of the intent case of acceptance criterion 3.
    *   A failed write after the intent: the response is `record_failed` with the plan id and the plan state.
    *   Health checks pass: `apply` with the plan's guard delay, then `confirm`, outcome `applied`. A `guard_delay_seconds` edited in the configuration between `fix_plan` and `fix_approve` does not change the `guard_delay` that `apply` carries. For `account_lock`: `guard_delay` `null` and no `confirm`.
    *   A failed health check: `apply`, no `confirm`, outcome `failed`, intent `reverse`, `reverse`, outcome `reversed`. A failed reverse intent write still sends `reverse`. A first failed health check stops the checks after it.
    *   An apply that is not `ok`: one `outcome` line, action `apply`, no health check, no `confirm` and no `reverse`.
    *   A failed reverse under an armed guard timer: after a failed health check of a plan with a guard delay, a reverse that the executor answers with `unreachable` writes outcome reverse `unknown` and ends the plan `unknown`, with the target busy.
    *   A failed reverse: after a failed health check of an `account_lock` plan, a reverse that the executor answers with `mode_failed` ends the plan `reverse_failed`, keeps the target busy (`fix_plan` gets `target_busy`), and a later `fix_reverse` sends `reverse` again and can end `reversed`.
    *   The state mapping of each executor reason above.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): `mod fix_flow;`, the two arguments, `decide` with the fix operations and their `malformed_request` checks, the verdicts and their calls, the plan table in `Gateway`, `corr` in `write`. The `#[allow(dead_code)]` on `mod health;` and its comment go. The module comment names the five built operations. The unit tests `refusal_reasons_come_in_order` and `arguments_parse` cover the new fields and arguments.
- [x] [crates/gateway/tests/support/ssh_server.rs](../../../crates/gateway/tests/support/ssh_server.rs) (modify): the replies behind a shared lock, with `SshServer::set_reply(command, reply)`, so that a test can change the `helper_checksum` reply after the apply and make `ssh_reconnect` fail. Existing behavior stays.
- [x] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify): `spawn` passes `--config` and `--executor-socket` in the temporary folder. A fake executor: a `UnixListener` in the temporary folder on a thread that keeps every request line and answers each with a reply that the test sets. Cases against the test SSH server with a password-login finding:
    *   Non-approver approves: an operator's `fix_plan` succeeds, and the operator's `fix_approve` and `fix_reverse` of that plan are `not_allowed`. The executor got nothing.
    *   Second plan for a busy target: a second `fix_plan` of the same target is `target_busy` and runs no SSH command.
    *   Record write fails before apply: after `fix_plan`, the record folder is removed, and `fix_approve` is `record_failed`. The executor got nothing. This fails the `approval` write. The `fix_flow.rs` unit test above covers a failed `intent` write.
    *   Failed health check reverses: the fake executor's `apply` handler changes the server's `helper_checksum` reply. The executor got `apply` with `guard_delay` 30 (the test configuration), then `reverse`, and no `confirm`. The record holds `approval`, `intent` apply, `outcome` apply `failed`, `intent` reverse and `outcome` reverse `reversed`, all with `corr` the plan id.
    *   Health checks pass: `apply` with `guard_delay` 30, then `confirm`, outcome `applied`. Then `fix_reverse` sends `reverse` and writes outcome `reversed`.
    *   A plan expires: with `plan_expiry_seconds = 1`, `fix_approve` after 2 seconds is `plan_expired`, and a new `fix_plan` of the target succeeds.
    *   No finding: a `fix_plan` on a clean target is `not_a_finding`, and the target is not busy after it.
    *   `approver_status_is_not_available` and the other tests that send a fix operation change to the new answers.
- [x] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify, rule 18): the two arguments in "Run", `src/fix_flow.rs` in "Files", the health line without "No caller uses them yet", the test line with the fix cases.
- [x] [docs/agents.md](../../agents.md) (modify, rule 18): the intro names M2-C. "What an agent can do": an agent never approves a plan and never reverses a fix, with the built operations named, and `fix_plan` among the operations an agent can run. The operations table marks `fix_plan`, `fix_approve` and `fix_reverse` built. New sections "The fix_plan operation", "The fix_approve operation" and "The fix_reverse operation" with requests, responses, refusal reasons and record lines. "The command line" keeps saying that `seawall fix` commands are not built.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "Processes on the tool's machine": the gateway's two new arguments and a bullet each for `fix_plan`, `fix_approve` and `fix_reverse` (requests, refusals, order of the lines, state mapping). "Closed lists": the "from an allowed address" sentence of the Health types bullet as in "Decisions". "Check files": the `management-port-public.toml` row of the class table without "`tcp_connect` from an allowed address". "Record": the actions `apply` and `reverse` of the fix lines and `corr` the plan id. "5.": the `fix_flow.rs` bullet and the M2 cases of `gateway_tests.rs` built here. "8.": `config.toml` is read by the gateway for the guard delay and the plan expiry.
- [x] [docs/install.md](../../install.md) (modify, rule 18): the `config.toml` sentences "No program reads it in M0. The guard delay and the plan expiry serve the fixes of milestone M2" say that the gateway reads the guard delay and the plan expiry at each `fix_plan`. The executor-unit lines stay ("Pre-review exclusions").
- [x] [scripts/tests/test_packaging.sh](../../../scripts/tests/test_packaging.sh) (modify): the comment on line 3 says that the gateway reads `packaging/config.toml` for the guard delay and the plan expiry, and that the test keeps the values from drifting.
- [x] [packaging/config.toml](../../../packaging/config.toml) (modify): the comment says that the gateway reads the guard delay and the plan expiry at each `fix_plan`. The values do not change.
- [x] Section "Writing audit" of this checklist (fill during exec): `crates/gateway/README.md`, `docs/agents.md` and `docs/install.md` are user-facing, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill. `docs/designs/seawall.md` is outside the audit (rule 18).
- [x] Run `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings`, `cargo test -p gateway --locked` and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p gateway --locked`: the unit tests of `fix_flow.rs` and `main.rs` above, and the cases of `gateway_tests.rs` above, each against the test SSH server on `127.0.0.1` and a fake executor socket in a temporary folder. No real executor, no real target and no SSH key of the user.
*   `cargo test --workspace --locked` in `scripts/check.sh`: the executor, checks and evidence crates do not change.

## Pre-review exclusions

*   No `seawall fix plan`, `fix approve` or `fix reverse` command and no fix card text: the CLI commands of M2 are a later task. The plan in the response holds what the fix card needs.
*   No re-check after the apply ("the check again" of CUJ 2): that is the `retest` operation, a later task.
*   No `recover.rs`: unfinished actions at start, the `pending` read and the settling of an `unknown` outcome are a later task. Until then, a target whose plan ended `unknown` stays busy until the gateway restarts.
*   No `stop` and `resume`: they stay `not_available` here and come with their own task. Their case "Stop then resume" in `gateway_tests.rs` comes with them.
*   No range run: the M2 range test of the fixes is a later task. It has to settle that `tcp_connect` reaches port 8080 of a range machine, which the range's forwards do not carry today.
*   No install of the executor unit: `docs/install.md` ("Never install or enable `packaging/seawall-executord.service` before M2 ships the fix flow") and the design's sentence in "8." ("The unit is not installed before the fix flow of M2 calls the executor") stay. With no `seawall fix` command, no person runs the fix flow yet. The task that ships the M2 fix commands changes both and the install steps.
*   No new external dependency. `tokio`, `serde`, `serde_json`, `toml`, `nix` and `checks` are already in [crates/gateway/Cargo.toml](../../../crates/gateway/Cargo.toml). The plan id reads `/dev/urandom` with `std::fs`.

## Writing audit

*   `crates/gateway/README.md`
    *   better-writing: two sentences over the concept limit of 22 words (the fix operations in the intro, the fix cases of the test line). Each was split into shorter sentences.
    *   no-ai-slop (detect, then edit): no finding.
    *   humanizer: no finding.
*   `docs/agents.md`
    *   better-writing: the intro sentence, the `target_busy` row of `fix_plan`, steps 5 and 6 of `fix_approve` and the run of `fix_reverse` were over 22 words. Each was split. "has no longer" became "no longer has" in two `not_in_scope` rows. The banned modal in the `plan_id_failed` row became "cannot". Diff review round 1 edit: the new paragraph on a reverse under an armed guard timer went after the guard-timer paragraph, not into step 6, which kept step 6 at four sentences. Code-review fixes edit (the `executor_busy` rows and `busy` in the state map): no finding.
    *   no-ai-slop (detect, then edit): no finding. Diff review round 1 edit: "its outcome state is `unknown`, not `failed`" lost the "not `failed`" contrast. Code-review fixes edit: no finding.
    *   humanizer: no finding. Diff review round 1 edit: no finding. Code-review fixes edit: no finding.
*   `docs/install.md`
    *   better-writing: no finding.
    *   no-ai-slop (detect, then edit): no finding.
    *   humanizer: no finding.

Spec review: required

## Code-review fixes

*   [x] Code review finding 1 (important, executor over its connection limit): the gateway runs at most 8 plans at once (`MAX_RUNNING` in `fix_flow.rs`). `start_approve` and `start_reverse` refuse a ninth with `executor_busy` and leave the plan as it was. The executor answers a connection over its limit with `busy` before it closes it, and the gateway maps `busy` to not changed. Tests: `at_most_eight_plans_run_at_once` (gateway unit) and `a_connection_over_the_limit_gets_busy` (executor). Docs: docs/designs/seawall.md (executor framing, `fix_approve` and `fix_reverse` refusals, state map) and docs/agents.md (`executor_busy` rows, `busy` in the state map).

## Handoff

*   Step done: triage of diff review round 3 (fix-diff), Final verdict: LGTM, reviewed head 7ce81222337598c7a66e3c83a59d4ea160a0c75a.
*   Head: this commit (`git log -1` on task/test-2346).
*   Next step: the code-review tail step.
*   Files to read: docs/tasks/test-2346/diff-review.md (## Round 3 (fix-diff)), docs/tasks/test-2346/code-review.md, docs/tasks/test-2346/followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
