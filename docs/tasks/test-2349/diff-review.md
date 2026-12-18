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
