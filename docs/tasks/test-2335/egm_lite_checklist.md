# Checklist: M0-G follow-ups: helper apply, confirm and reverse

Macro task: 01a28961-71f4-73a7-ba69-05172d06fa08
Task id: test-2335
Branch: task/test-2335
Review baseline: 1139f107eac7e8682faf0d1882731d46e3a92da4
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "The helper", "Closed lists" and "What the tool places on a target"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 6, shellcheck on `helper/seawall-helper`, step 10, `helper/tests/refused_input.sh`, and the CI workflow `.github/workflows/ci.yml`), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change)

## Goal

Close the nine open follow-ups that the reviews of M0-G (TEST-2319) left in [docs/tasks/test-2319/followups.md](../test-2319/followups.md). Each item is fixed, or recorded below as contested with evidence. The modes, their word counts and the exit codes 0, 1, 2 and 64 keep their meaning. The `pending` fact keeps its output form, so the gateway's `inspect` client ([crates/gateway/src/read.rs](../../../crates/gateway/src/read.rs)) does not change.

## Dependency

M0-G (TEST-2319) merged as 720e4f9, and TEST-2327, which also changed `helper/seawall-helper`, merged as 1373cb4. Both are on `main` at the review baseline 1139f10, where the branch starts.

## Change targets

- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `valid_plan_id` (spec review round 1, finding 6, P3): a plan id matches `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`. It starts with a letter or `_`, so a guard delay, which is all digits, never passes as a plan id, and `apply ssh_disable_password_login 300` exits 64. No plan id exists yet outside the helper: the gateway and the executor do not make plan ids (`grep -rn plan crates` finds none), so the narrower rule breaks no caller. The header comment of the helper and the comment above `valid_plan_id` give the new pattern. `fact_pending` uses `valid_plan_id` too, so a saved state or a timer whose plan id starts with a digit is no longer listed. None can exist on a target where this helper ran, and M0-G was never installed on a target outside the test containers.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `take_lock` and `write_mode_plan` (spec review round 2, finding 2, P2): a `reverse` that its own timer started waits for the lock with no time limit (`flock 9`), and every other run keeps `flock -w 60 9`. The helper tells the timer's run by its control group: the line of `/proc/self/cgroup` is `0::/system.slice/seawall-reverse-<plan id>.service` for the service that `systemd-run` made, with the plan id of the `reverse` itself. A `reverse` over SSH runs in the session scope of the `seawall-write` login, under `/user.slice/`, and the account cannot move a process into a system service. A file that cannot be read, or any other content, counts as a manual run, which keeps the 60 seconds. `confirm` still stops the service, which ends a waiting reverse. [⚠️ UNVERIFIED] The `/proc/self/cgroup` form of a transient service on Debian 13 and Ubuntu 24.04 (cgroup v2 only), and that the line keeps the form under `sudo`, which the timer's run does not use. Checked in the containers of the test plan.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `reverse` and `confirm` (diff review round 1, finding 2, P2): every `quit 2` of `reverse` first writes the marker file `reverse-failed` into the saved state (`: >"$saved/reverse-failed"`, failure ignored, because the exit 2 already says the target can be changed). `confirm` checks the marker after the lock and before it stops the units: when `$saved/reverse-failed` exists, it exits 2 with "a reverse of <plan id> failed, so the target can be part-restored. The saved state stays". A later `reverse` that succeeds removes the saved state with the marker. `reverse` reads only `step`, `status` and `table`, so the marker does not change its checks. `apply` refuses a plan id that has a saved state, so the marker never meets a new step.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `apply` (diff review round 1, finding 3, P3): when `mkdir -m 0700 "$state_dir"` fails, `apply` exits 1 "cannot create" only when `$state_dir` is still not a directory, so a second first-time `apply` that lost the race goes on to the lock. The mode of a folder made by the other run is 0700 too, because both runs set `umask 077` and `-m 0700`.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `apply` (diff review round 1, finding 4, P3): when `systemd-run` fails, `apply` calls `stop_unit "seawall-reverse-$plan_id.timer"` (result ignored) before it removes the saved state and exits 1, so a timer that `systemd-run` created before it failed does not block a retry of the plan id. The step did not run, so exit 1 stays right also when the stop fails. A timer that stays loaded then runs a reverse that finds no saved state and exits 1, and changes nothing.
- [ ] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18), section "The helper": the plan-id sentence gives the new pattern and says that a guard delay, all digits, never passes as a plan id. The lock paragraph says that a reverse started by the timer waits with no limit, how the helper tells that run, and that every other run waits at most 60 seconds. It gets the sentence of diff review round 1, finding 1 (P2): `confirm` takes the lock first, so a `confirm` that gets the lock after a waiting reverse of the timer exits 1, because the reverse ran. It says that a failed reverse leaves the marker and that `confirm` then exits 2, that `apply` removes a timer that `systemd-run` left after a failure, and how the gateway resolves a `confirm` intent with no outcome (code review, finding 1, nit): it sends `confirm` again. A second `confirm` is safe, because a stopped or unloaded unit counts as stopped. Exit 0 means confirmed, exit 1 with no saved state means the reverse ran, and exit 2 means the target can be changed. The `pending` fact stays as it is. The `account_lock` text (here or in "Closed lists") says that `usermod -L` locks the password only, so with `UsePAM yes` sshd still accepts a key login to the account (code review, finding 2, nit).
- [ ] [helper/install.md](../../../helper/install.md) (modify, rule 18): the plan-id rule of the apply section gives the new pattern. The lock bullet and the bullet "A reverse that the timer starts and that waits more than 60 seconds for the lock exits 1" say that the timer's reverse waits with no limit and the other runs at most 60 seconds. The `confirm` text gets the sentence of diff review round 1, finding 1, and says that `confirm` exits 2 after a failed reverse. The exit-code list says the same for exit 2. The `account_lock` row of the step table says that `usermod -L` locks the password only and that a key login to the account still works with `UsePAM yes`.
- [ ] [helper/tests/refused_input.sh](../../../helper/tests/refused_input.sh) (modify): `apply ssh_disable_password_login 300`, `apply account_lock admin 300`, `apply firewall_restrict_port 22 10.0.0.1 300`, `confirm 300`, `reverse 1p` and `reverse 9` are refused with exit 64. The accepted cases keep plan ids that start with a letter or `_` (add one `_p1` case). `long_id` and the other accepted plan ids are checked against the new pattern.
- [ ] Diff review round 2 (rebase), finding 1 (P3), the CI run: `main` runs the `check` job of `.github/workflows/ci.yml`, which covers `helper/tests/refused_input.sh` and the shellcheck of `helper/seawall-helper`, and it passed on every run since M0-G merged, last on the push of 1139f10 to `main` and on the pull requests of TEST-2327 and TEST-2325 (`gh run list --workflow ci`). The pull request of this task must also pass its first `check` run. A failure there is fixed in the helper or its test in this task.
- [ ] Section "Writing audit" of this checklist (fill during exec): `helper/install.md` is a user-facing document, so it gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per skill.
- [ ] [docs/tasks/test-2319/followups.md](../test-2319/followups.md) is a merged record and stays as it is. This checklist and the reviews of this task record each item's outcome.
- [ ] Run `shellcheck helper/seawall-helper helper/tests/refused_input.sh`, `dash -n helper/seawall-helper`, `sh helper/tests/refused_input.sh`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

Docker runs on the build machine. As in M0-G and TEST-2327, throwaway `debian:13` and `ubuntu:24.04` containers with systemd as PID 1 and `--privileged`, with the helper and the rule installed by the code blocks of `helper/install.md` and the write modes run over SSH as `seawall-write` with the write key. Nothing about the containers is committed.

*   Plan id: `apply ssh_disable_password_login 300` and `apply ssh_disable_password_login 300 60` exit 64 with "the plan id is not valid". `apply ssh_disable_password_login p1 300` exits 0 with a loaded timer. `refused_input.sh` covers the refusals on the build machine and with `--on-target`.
*   The control group: `cat /proc/self/cgroup` in a `systemd-run --unit=seawall-reverse-p9 --on-active=1s` service prints `0::/system.slice/seawall-reverse-p9.service`, and over SSH as `seawall-write` through `sudo` it prints a `/user.slice/` line. Recorded in this checklist, which removes the UNVERIFIED tag.
*   Timer reverse with no limit: `apply ssh_disable_password_login p2 30`, then a root shell holds `flock /var/lib/seawall-target/.lock sleep 120`. The timer's reverse waits past 60 seconds and restores the step once the lock is free (`ssh_password_login` back to `enabled`, the saved state gone, the service exits 0 in the journal). A manual `reverse` under the same held lock exits 1 after 60 seconds. `confirm p3` while the timer's reverse of `p3` waits stops the service, exits 0, and the step stays.
*   Failed reverse marker: `apply account_lock test p4 30`, then the saved `status` file of `p4` set to `X` by hand. The timer's reverse exits 2 and leaves `reverse-failed` in the saved state. `confirm p4` exits 2 with the part-restored reason. With `status` set back to `P`, `reverse p4` exits 0 and removes the saved state with the marker. `confirm` on a plan with no marker exits 0, and a second `confirm` exits 0 too.
*   `mkdir` race: with `/var/lib/seawall-target` removed, two `apply account_lock` runs of different plan ids started together both exit 0 (repeated 20 times). A file at `/var/lib/seawall-target` still gives exit 1 "is not a directory".
*   `systemd-run` failure: a wrapper at `/usr/bin/systemd-run` (restored after) that runs the real command and then exits 1. `apply ssh_disable_password_login p5 60` exits 1 "systemd-run failed", the timer `seawall-reverse-p5.timer` is not loaded, the saved state is gone, and with the real command back a retry with `p5` exits 0.
*   `account_lock` key login: with `test` locked by `apply account_lock test p6`, an SSH login as `test` with a key in its `authorized_keys` still succeeds under `UsePAM yes`, and a password login fails. This is the fact that the documents state.
*   The M0-G cases of TEST-2327's "Fact commands" (`firewall_restrict_port` with and without a guard, `confirm`, `reverse`, `ssh_disable_password_login` and its restore failures, `account_lock` and its reverse) give the same results.
*   `helper/tests/refused_input.sh` passes as a normal user on the build machine and with `--on-target` in both containers.

## Pre-review exclusions

*   The `pending` fact keeps its form (code review, finding 1): the design defines the gateway's resolution of a `confirm` intent with no outcome instead, which the finding offers as the other fix. A marked form changes the gateway's `inspect` client.
*   `account_lock` keeps `usermod -L` with no account expiry (code review, finding 2): the documents state the limit, which the finding offers as the other fix. An expiry adds a second saved value and a second restore path to the step.
*   No new dependency and no pin change: the container images are test inputs, as in M0-G, so rule 20 does not apply.
*   The other follow-ups of earlier tasks are out of this task.

Spec review: required

## Handoff

*   Step done: checklist.
*   Head: the commit "docs: checklist of TEST-2335".
*   Next step: spec review round 1.
*   Files to read: egm_lite_checklist.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
