# Diff review: TEST-2326

## Round 1

Reviewed head: 9b1da27159a847df0f5a010267c51299de0c3ae1

[✅ LGTM]

Checked at head 9b1da27159a847df0f5a010267c51299de0c3ae1 against the merge base 082b878d92f4730432f0af18a188c449019b3939:

*   Gate unchanged: `git diff 082b878 -- scripts/check.sh scripts/merge.sh scripts/rebase-clean.sh .githooks scripts/lib .github` is empty. No hook, script or workflow calls the module, and `docs/dagger-pilot.md` says so.
*   The module's checks run the same commands as `scripts/check.sh`, and the shellcheck file list uses the same `git ls-files` pathspecs.
*   Rule 20: cargo-deny 0.22.3, ShellCheck v0.12.0 and sccache v0.21.0 are the newest GitHub releases. Python 3.15.3 is the newest CPython tag. The digests of `rust:1.100.1-slim-trixie` and `python:3.15.3-slim-trixie` match Docker Hub. Dang SDK v1.0.1 is its newest tag. Dagger v1.0.0-beta.32 is the owner exception recorded in the checklist and next to the pin in the comparison.
*   The acceptance criteria are met: cold, warm and one-crate-edit times for the four setups against `scripts/check.sh`, the answer on rerunning one check with what it needs, and a recommendation (adopt in part) with the reasons and the smallest next task. The summary figures in "Recommendation" (39 to 61 s Dagger cold, 7.3 to 7.4 s local cold, 8.6 to 11.0 s Dagger edit, 76 to 122 s for `scripts/check.sh`) agree with the table.
*   Spot check of the sources: dagger.io/pricing lists no free plan, and its cheapest plan is 20 dollars a month, as the comparison says.
*   `scripts/check_docs.py`: 34 files, 0 problems.

[P3] `.dagger/modules/seawall-checks/main.dang`, `shellcheckScript` (lines 183-193 of the file): with an empty file list, the script prints one empty `shellcheck-file: ` line and runs `shellcheck` with no arguments, which fails. `scripts/check.sh` (lines 87-89) skips the call when the list is empty. The repository has shell files today, so the pilot is not affected. Fix: guard the call with `if [ "$#" -gt 0 ]`, as `scripts/check.sh` does.

[P3] `docs/dagger-pilot.md`, "Times" table: the Dagger warm cells (1.1 to 1.6 s) are cached results with no check run, while the local warm cells run every step. A bullet below the table says so, but a reader of the table alone compares unlike runs. Fix: mark the Dagger warm cells "(cached result)" in the table.

[P3] `docs/dagger-pilot.md`, "Times" table, row 2: the fetch of cold run 1 took 11.4 s against 1.7 to 2.1 s in every other local cold run, with no note on why. Fix: add one line saying the cause (network, for example) or that it is unexplained noise.

### Triage

All three findings are [P3]. The round passed, so this round changes nothing outside the records folder (rule 5). Each one goes to `followups.md`.

1.  [P3] `shellcheckScript` with an empty file list: PROPOSE FIX, deferred to `followups.md`. The fix is right, but it changes the module after the reviewed head.
2.  [P3] Dagger warm cells in the "Times" table: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.
3.  [P3] The 11.4 s fetch of cold run 1: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: f7dde2a3d410bc69a97e03e014f44b91da5c5cf8

[✅ LGTM]

Fix-diff round (AGENTS.md rule 16): reviewed only `git diff 9b1da27159a847df0f5a010267c51299de0c3ae1` at head f7dde2a3d410bc69a97e03e014f44b91da5c5cf8.

Checked:

*   Code-review finding 1: `.dagger/modules/seawall-checks/main.dang` lines 119-126 now run `aptGit` in `rustToolchain`, before `rust` mounts `rustSource` (line 129), and `deny` (lines 45-51) no longer runs `apt-get`. Every Rust check inherits the install from the same cached base, and `aptGit` also installs `ca-certificates`, which the advisory fetch over HTTPS needs. The fix is right, and `gitBase` was already ordered the same way.
*   Code-review finding 4: `shellcheckScript` (lines 191-204) now prints the list and runs `shellcheck` only when `$#` is greater than 0, which matches `scripts/check.sh`. With `set -u`, `"$@"` on an empty list is not reached, so the guard also avoids that path.
*   Code-review finding 2: `docs/dagger-pilot.md` rows 3a, 3b and 4 of the "Times" table (7.1, 2.9, 3.2) agree with the Recommendation bullet (line 11), the bullet below the table (line 44) and the checklist's "Code-review fixes". The old figures (11.0, 8.6, 9.0) and their cause are kept and labelled. No other place in the comparison still cites the old Dagger edit figures or says that Dagger makes the loop slower. The recommendation (stop Dagger for now) still follows from the new numbers: the best Dagger edit time equals the local 2.9 seconds, and cold runs stay far slower.
*   The method text at line 150 and the beta finding at line 101 describe the new placement of the `git` step correctly.
*   Gate unchanged: the fix diff touches only the module, `docs/dagger-pilot.md` and the records folder.
*   No dependency is added or updated by the fixes (the pins are the same as in round 1), so rule 20 has nothing new to judge.
*   `scripts/check_docs.py` at the head: 37 files, 0 problems.

[P3] `docs/dagger-pilot.md`, "sccache hit rates" (lines 53-65): the setup 4 edit rows do not say whether they come from the first module or from the edit runs after the fix, while the bullet at line 44 says the cold and warm rows come from the first module. The fix touched only the `git` step, so the `clippy` and `test` counts should not differ, but a reader cannot tell. Fix: add one sentence naming which runs the setup 4 statistics come from.

[P3] `docs/dagger-pilot.md` line 44: the rerun edit rows were taken under a load average of about 8, the first ones and the local rows under 5.6 to 6.0. The text says so, but the Recommendation bullet at line 11 compares the 2.9-second Dagger figure with the 2.9-second local figure as equal without that caveat. Fix: add "under a higher load" or a pointer to the bullet at line 44 in the Recommendation bullet.

### Triage

Both findings are [P3]. The round passed, so this round changes nothing outside the records folder (rule 5). Each one goes to `followups.md`.

1.  [P3] Source of the setup 4 rows in "sccache hit rates": PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.
2.  [P3] Load caveat missing from the Recommendation bullet: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 5296ca9fbc425d13576645c1f6f7a0a07c360385

[✅ LGTM]

Clean claim checked. I ran `git range-diff --creation-factor=100 082b878d92f4730432f0af18a188c449019b3939..ee587e6f5aac43856ffadbcfb6c975440c03110f 76765aeb67b7a5fd34c4007255356f5e414c85d2..5296ca9fbc425d13576645c1f6f7a0a07c360385` in the worktree. Its output is the same as the range-diff file of the round, byte for byte.

- All 14 task commits pair with `=`. No commit is unpaired, and no pair shows a changed added or removed line or a changed file header. Both ranges have 14 commits.
- The new head 5296ca9fbc425d13576645c1f6f7a0a07c360385 is the reviewed head and the worktree `HEAD`. The worktree is clean.
- The new base 76765aeb67b7a5fd34c4007255356f5e414c85d2 is `origin/main` and the merge base of the new head. The old base is the merge base of the old head.
- The last reviewed head f7dde2a3d410bc69a97e03e014f44b91da5c5cf8 is an ancestor of the old head ee587e6f5aac43856ffadbcfb6c975440c03110f. Between them, only `docs/tasks/test-2326/` files changed: `code-review.md`, `diff-review.md`, `egm_lite_checklist.md` and `followups.md`. No unreviewed code is carried.

P2 findings. `main` moved after the pilot measured, so two statements in the comparison are now stale. The range-diff does not show them, and they do not change the recommendation:

- [P2] `docs/dagger-pilot.md` lines 159: the edit setup calls `crates/evidence` "the only crate of the workspace". `main` now also has `crates/gateway`. Fix: say "the only crate of the workspace when the pilot ran".
- [P2] `docs/dagger-pilot.md` lines 12 and 40: the steps that the module does not port are listed as gitleaks, the runner stub test and the shell tests. `main` added a `helper-tests` step to `scripts/check.sh` (`helper/tests/refused_input.sh`), and the module does not port it either. Fix: name the step, or say that the list and the times are from the `scripts/check.sh` of the measured base.

### Triage

The clean claim holds, and both findings are [P2]. The round passed, so this round changes nothing outside the records folder (rule 5). Each one goes to `followups.md`.

1.  [P2] `docs/dagger-pilot.md` calls `crates/evidence` the only crate of the workspace, but `main` now also has `crates/gateway`: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.
2.  [P2] `docs/dagger-pilot.md` does not name the new `helper-tests` step of `scripts/check.sh` among the steps that the module does not port: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.

Final verdict: LGTM
