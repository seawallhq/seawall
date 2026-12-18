# Diff review: TEST-2349

## Round 1

Reviewed head: 7e3fb8a974d39a30f685bc3430233c3ef38afb50

[✅ LGTM]

[P3] crates/cli/src/uninstall.rs:74-80 (TARGET_COMMANDS), docs/install.md:192-198: the target commands run `userdel -r seawall-read` and `userdel -r seawall-write`, but helper/install.md creates the accounts with `useradd --user-group`. On a host where `USERGROUPS_ENAB` is not yes, the groups `seawall-read` and `seawall-write` stay behind. The tool's own machine already handles this case in `Removal::run` (the comment on `USERGROUPS_ENAB`), so the target side is inconsistent with it. Debian 13 and Ubuntu 24.04 default to yes, so this is a nit. Fix: add `groupdel seawall-read` and `groupdel seawall-write` with `|| true`, or a note in docs/install.md, or leave a follow-up.

[P3] crates/cli/src/uninstall.rs:265 and 321, docs/install.md:190: a run that fails after step 3 has removed `etc/seawall/` (for example at `userdel`, as the test `uninstall_stops_at_a_failed_command_and_a_second_run_goes_on` shows) prints no target lines and no target commands, because the failure returns early. The second run then finds no scope file and prints no `target:` lines either. So after a partial failure, the operator never sees the target names that docs/install.md says the command prints. The target commands are the same for every target, so nothing is lost for the commands themselves. Fix: print the targets and the target commands on the `uninstall_failed` path too, or say in docs/install.md that a rerun after a failure may not list the targets.

Notes from the review (no finding):
- Known risk [P1] (the chown on a second run): settled by the code. `ids_to_free` in `Removal::run` gates `chown -R 0:0` on one of the tool's users or groups still being listed in `etc/passwd` or `etc/group` under the root. `uninstall_removes_each_item_and_a_second_run_removes_nothing` checks that the second run prints `nothing to remove` and `kept <record folder>` without ` owner root`, and that it logs no command.
- `retest.rs` follows the Decisions. A pair is closed by a clean line or by an applied `apply` outcome whose corr is the plan of the pair. fix_flow writes the apply outcomes with component `gateway` and action `apply`, and the `fix_plan` check line carries `outputs.plan.plan_id`, so the outcome rule matches real records. Open human-only pairs, `skipped`, `skipped_checks` and the no-pair line match the design and docs/agents.md.
- `cargo test -p gateway -p cli --locked` passes at the reviewed head.
- The writing audit has an entry for each of the four changed user-facing documents and for each of the three skills.

### Triage

1.  [P3] Groups `seawall-read` and `seawall-write` left on a target where `USERGROUPS_ENAB` is not yes. PROPOSE FIX, later: the round passed, so the code stays at the reviewed head. Written to followups.md.
2.  [P3] No target lines after a run that fails once `etc/seawall/` is gone. PROPOSE FIX, later: the round passed, so the code stays at the reviewed head. The target commands are the same for every target, so the operator loses only the names. Written to followups.md.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 12752fb8179a1bef92b129e25d420d26ebdf9d75

[✅ LGTM]

[P3] docs/agents.md:424 (the `uninstall_failed` row), docs/install.md:188: the failed run now prints everything that `target_part` gives, which includes the `record unreadable: <error>` and `scope file unreadable: <detail>` lines when they apply (crates/cli/src/uninstall.rs:313-345). The row lists only "the `placed` lines, the target names and the target commands", and docs/install.md names only the target names and commands. That is accurate for the common case and the JSON sentence ("the same keys as a whole run, without `kept`") covers `record_error` and `scope_error`. Fix, optional: say "then the lines of a whole run after `kept`", or name the two unreadable lines.

Notes from the review (no finding):
- `target_part` in crates/cli/src/uninstall.rs:313-345 moves the old success-path code unchanged: same line order (record error, `placed`, scope error, `target:`, `on each target:`) and the same five JSON keys. The whole-run output is unchanged, and the existing whole-run tests still pass.
- On the failure path (crates/cli/src/uninstall.rs:369-383), `targets` and `scope_error` come from `scope_targets`, which runs before `Removal::run`. So the failed run names the targets even after it removed `etc/seawall/`. This settles the code-review finding. `Outcome::failure` sets `ok`, `error` and `detail`, and the inserted keys do not overwrite them.
- The test `uninstall_stops_at_a_failed_command_and_a_second_run_goes_on` (crates/cli/tests/cli_tests.rs:2107-2140) checks the text lines of the failed run with the scope file gone. It also checks the JSON keys (`placed`, `targets` empty on the second failed run, five `target_commands`, no `kept`). `cargo test -p cli --locked uninstall` passes at the reviewed head (11 tests).
- The module doc, the design's `uninstall.rs` entry, docs/agents.md and docs/install.md match the code. The checklist's writing audit has code-review-fix entries for docs/install.md and docs/agents.md under all three skills. followups.md closes the matching P3 from diff review round 1.

### Triage

1.  [P3] The `uninstall_failed` row in docs/agents.md and docs/install.md name only the `placed` lines, the target names and the target commands, not the `record unreadable` and `scope file unreadable` lines. PROPOSE FIX, later: the round passed, so the documents stay at the reviewed head. The JSON sentence already covers `record_error` and `scope_error`. Written to followups.md.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: c78e7cf1c96ccbbd60967cb74e489aa18229ecb8

[✅ LGTM]

Rebase round: I reviewed the whole task diff against the new origin/main (4cd795d, "CLI: split main.rs into modules", TEST-2353). The task's CLI code moved from crates/cli/src/main.rs and crates/cli/src/uninstall.rs into crates/cli/src/commands/retest.rs, commands/status.rs and commands/uninstall.rs. Compared with the last reviewed head, uninstall.rs changes only its imports (`crate::output::Outcome`, `crate::record::RETRY_DELAY`). `retest_outcome`, `check_skipped_item` and `check_skipped_check` are the same apart from their module. `CHECK_LIMITS` became `pub(crate)` so that retest can share it. The test_packaging.sh assertions now read commands/check.rs and commands/retest.rs. The design entry now names `crates/cli/src/commands/uninstall.rs`. The gateway, the packaging units, sysusers.conf and the CLI tests are the same as at the last reviewed head. scripts/check.sh passes at c78e7cf.

Known risk (chown only while a tool user or group exists): `Removal::run` in crates/cli/src/commands/uninstall.rs sets `owner_root` only when etc/passwd or etc/group names one of the tool's users or groups and the record folder exists. The second run in `uninstall_removes_each_item_and_a_second_run_removes_nothing` (crates/cli/tests/cli_tests.rs) checks `nothing to remove`, `kept` without ` owner root`, `owner_root: false` and an empty command log. The risk is settled.

[P3] docs/tasks/test-2349/egm_lite_checklist.md, "Change targets" and "Decisions": these still name crates/cli/src/main.rs as the home of `retest` and `status`, and crates/cli/src/uninstall.rs as the uninstall module. After the rebase they are crates/cli/src/commands/retest.rs, commands/status.rs and commands/uninstall.rs. Fix: add a build note that records the move.

[P3] crates/cli/src/main.rs, module comment ("and `status`, every result is `clean`. `commands/fix.rs` and `commands/control.rs` give the exit 0"), and crates/gateway/src/main.rs, the doc comment of `decide` ("`resume` and `retest` take no field, and other fields are ignored. Every other operation is not built"): these comment lines are longer than the 100 columns of the code around them. Fix: rewrap them.

### Triage

1.  [P3] The checklist's "Change targets" and "Decisions" still name crates/cli/src/main.rs and crates/cli/src/uninstall.rs, which the rebase moved to crates/cli/src/commands/. PROPOSE FIX, done in this round: a build note in the checklist records the move. The checklist is in the records folder, so no code changes after the reviewed head.
2.  [P3] A module comment line in crates/cli/src/main.rs (line 15, 102 columns) and the doc comment of `decide` in crates/gateway/src/main.rs (line 1950, 103 columns) are longer than 100 columns. PROPOSE FIX, later: the round passed, so the code stays at the reviewed head. Written to followups.md.

Final verdict: LGTM
