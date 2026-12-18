# Diff review: TEST-2335

## Round 1

Reviewed head: 2b989974c0a4497990337d754dcc14f61407311f

[✅ LGTM]

All nine follow-ups are fixed or contested with evidence (code review finding 1 is contested and moved to `docs/tasks/test-2335/followups.md`, and the record holds no `confirm` intent to resolve). The helper changes match the checklist and the design's "The helper" and "Closed lists". The marker is written on every exit 2 of `reverse` and on the exit 2 of `apply`. `confirm` checks the marker after the lock and before it stops the units. The `mkdir` race and the `systemd-run` failure paths now clean up. The timer's own run is told apart by the exact `/proc/self/cgroup` line, which suits the cgroup v2-only targets that the design names (Debian 13 and Ubuntu 24.04). The `refused_input.sh` cases cover the narrower plan-id rule. `shellcheck` and `dash -n` pass, and `sh helper/tests/refused_input.sh` passes 343 cases at the reviewed head.

[P3] docs/threat-model.md:49: the bullet now reads "The timer's reverse waits for the lock with no time limit. Every other run of the helper waits at most 60 seconds." It sits under "The M0 runs found these limits. [M0 answers](m0-answers.md) names the run behind each.", but it no longer states a limit, and `docs/m0-answers.md` no longer names a run behind it. Fix: either remove the bullet, or reword it as the limit it leaves behind, for example "The timer's reverse waits for the lock with no time limit, so a run that holds the lock and hangs also holds back the scheduled reverse." Keep the 60-second wait of the other runs as a separate fact if it stays.

[P3] docs/tasks/test-2335/egm_lite_checklist.md, the change target "Diff review round 2 (rebase), finding 1 (P3), the CI run", is still open. Check it off only after the first `check` run of the pull request passes, and record the run there.

### Triage

*   [1] [P3] PROPOSE FIX, deferred. Confirmed: docs/threat-model.md line 49 sits under "The M0 runs found these limits. [M0 answers](m0-answers.md) names the run behind each.", and `docs/m0-answers.md` holds no run behind the timer's wait with no time limit. The round passed, and a change outside the records folder needs a new round (rule 5), so the rewording goes to followups.md: state the limit that stays, that a run that holds the lock and hangs also holds back the scheduled reverse, and keep the 60-second wait of the other runs as a separate fact.
*   [2] [P3] PROPOSE FIX, deferred. Confirmed: the change target "Diff review round 2 (rebase), finding 1 (P3), the CI run" in egm_lite_checklist.md is open on purpose, because no pull request exists yet. The step after the pull request opens checks it off once the first `check` run passes, and records the run there. It goes to followups.md so that it is not lost.

Both findings go to followups.md.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 56083fa9313e7d31e34a938b750ccc96f63af47e

[✅ LGTM]

The fix of code review finding 1 is correct and minimal. In helper/seawall-helper, `write_mode_plan` (lines 1357-1376) now sets `timer_run=1` when any line of `/proc/self/cgroup` ends in `:/system.slice/seawall-reverse-<plan id>.service`, which matches the v2 line `0::...`, the hybrid `name=systemd` line and the legacy controller lines. The `$nl` framing anchors the end of a line, so `p10` and a `.service.x` suffix do not match, and a plan id holds no glob character (`valid_plan_id`), so the `case` pattern is literal. When no line matches, the `MainPID` of `seawall-reverse-<plan id>.service` compared with `$$` is a sound fallback: the service runs the helper as its main process, the check runs before `take_lock`, so the 60-second or unlimited wait is chosen right, and a failed `systemctl show` leaves `wm_pid` empty, which falls back to a manual run. A manual `reverse` (over SSH through `sudo`) never has the service's main PID, so it still stops the service and ends a waiting reverse of the timer. `reverse` (lines 1428-1436) skips the stop of the service only for the timer's own run, and the comment says why. The design's lock paragraph of "The helper" (docs/designs/seawall.md line 178) states both checks and that the timer's run stops only the timer, which matches the code. `helper/install.md`, `docs/threat-model.md` and `docs/m0-answers.md` do not name the check, so no other document goes out of date. At the reviewed head, `shellcheck` and `dash -n` on `helper/seawall-helper` pass, and `sh helper/tests/refused_input.sh` passes 343 cases.

[P3] docs/tasks/test-2335/egm_lite_checklist.md, the second change target (`take_lock` and `write_mode_plan`): it still says that the helper tells the timer's run by the one line `0::/system.slice/seawall-reverse-<plan id>.service` and that "any other content, counts as a manual run". The section "Code-review fixes" supersedes it, but a reader of the change target alone gets the old rule. Fix: add to that change target a short pointer, for example "Changed by the code-review fixes: any line that ends in the service, then the MainPID check."

### Triage

*   [1] [P3] PROPOSE FIX, fixed in this round. Confirmed: the second change target of egm_lite_checklist.md (`take_lock` and `write_mode_plan`) still gives the one exact `0::` line as the only test. The checklist is in the records folder, so the fix fits this round: the change target now ends with a pointer to "Code-review fixes", which names the check by any line that ends in the service, then the `MainPID` check.

No finding goes to followups.md.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 892e81d69d878077bf71dbc3950da86030241d13

[✅ LGTM]

Whole-diff (rebase) round at 892e81d69d878077bf71dbc3950da86030241d13 against origin/main 1292d78. The diff file matches `git diff 1292d78 HEAD`. The range-diff pairs every task commit as "=", and 892e81d is the commit after the rebase. It moves the `usermod -L` clause of the "Step types" bullet behind a ". It runs" sentence, so `design_names` in crates/checks/tests/format_tests.rs still reads exactly the three step types. shellcheck 0.12.0 passes on helper/seawall-helper and helper/tests/refused_input.sh. The check log of 892e81d ends with `check.sh: PASS 892e81d...` and `refused_input: PASS 343 cases`. No dependency or pin changes, so rule 20 does not apply.

[P2] crates/checks/src/lib.rs:782-789 (and its test at lines 1135-1148): the rebase brought in TEST-2337's checks crate, which keeps its own copy of the plan-id rule with the old pattern `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$` (doc comment and `b[0].is_ascii_alphanumeric() || b[0] == b'_'`). This task narrows the helper's rule to `^[A-Za-z_][A-Za-z0-9_-]{0,63}$` (helper/seawall-helper `valid_plan_id`, docs/designs/seawall.md line 176, helper/install.md). The checklist premise "No plan id exists yet outside the helper" no longer holds on the new base. Failure scenario: a check file with `detect.fact = "pending"` and `detect.finding = "300"` passes `valid_finding`, but the helper can never print that plan id, so the check can never match. The design's "Check files" rule says `detect.finding` is "a value that the fact can print". `Fact::Pending.can_print` also accepts a `pending` line that starts with a digit, which the helper no longer prints. Fix: in `valid_plan_id` of crates/checks/src/lib.rs, make the first byte `b[0].is_ascii_alphabetic() || b[0] == b'_'`, update its doc comment to the new pattern, add `"300"`, `"1p"` and `"9"` to the rejected ids of `package_names_and_plan_ids`, and add crates/checks/src/lib.rs to the change targets of the checklist. Another option is to record the gap as a follow-up for the checks crate.

### Triage

*   [1] [P2] PROPOSE FIX, deferred. Confirmed: `valid_plan_id` in crates/checks/src/lib.rs still documents `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$` and accepts a first byte with `b[0].is_ascii_alphanumeric() || b[0] == b'_'`, while `valid_plan_id` in helper/seawall-helper (lines 92-96) accepts only `[A-Za-z_]*` as the first character. The checks crate came in with the rebase from TEST-2337. The round passed, and a change outside the records folder needs a new round (rule 5), so the fix goes to followups.md: narrow the first byte in the checks crate to `b[0].is_ascii_alphabetic() || b[0] == b'_'`, update its doc comment, and add `"300"`, `"1p"` and `"9"` to the rejected ids of `package_names_and_plan_ids`.

The finding goes to followups.md.

Final verdict: LGTM
