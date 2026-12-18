# Diff review: TEST-2341

## Round 1

Reviewed head: a335ba3d64b7998e7d1d43dfd46dfebb7d02bdd9

[✅ LGTM]

[P2] docs/tasks/test-2341/egm_lite_checklist.md lines for `range/test-m1.sh` and "How the test reaches each case" (the `helper-fails` bullet): both `[⏳ ACK]` tags are settled by the range run ("Settled: ..." follows each one), but the tags stay in the text. Fix: drop the two `[⏳ ACK]` tags, or turn them into plain statements that cite the range run of c214353, so that no settled assumption still reads as open.

[P2] .github/workflows/integration.yml lines 43-44 and range/up.sh lines 34-35, with the checklist's two `[⚠️ UNVERIFIED]` items (the `ovmf` file names on `ubuntu-26.04` and `/dev/kvm` on the runner): both stay open until the first `integration` run, and the acceptance criterion "one passing run ... in CI" plus the versions in docs/dependencies.md (unchecked change target) wait on it too. The plan for this is sound (a failing `Install system packages` step prints `dpkg -L ovmf`, and `Enable KVM` ends with `ls -l /dev/kvm`). Fix: after the run, fill "## CI run" and the package versions, clear both tags, and, when the firmware paths or the workflow change, run the new diff-review round that the checklist already plans.

[P3] README.md line 47: "It runs in CI on each change that touches more than the documentation" is slightly wider than the light paths of scripts/check-integration.sh lines 50-51, which also make a change under `.claude/` light, and `.claude/` holds code (hooks, workflows) as well as documentation. Fix: "on each change outside the light paths of AGENTS.md, \"The integration check\"", or name `.claude/` next to the documentation.

Checked and found sound:
- range/test-m1.sh covers every part of the M1 pass condition in "Milestones": `finding` for each of the four check files on both planted machines and `clean` on both clean machines (16 lines, each with a fingerprint), `check_failed` / `read_failed` / `cannot_read` for the failing helper command with the other three files `clean`, `refused` with `host_key_mismatch` and with `helper_checksum_mismatch`, then `seawall evidence export` and `scripts/verify_chain.py` on the copy. The exit codes match the header of crates/cli/src/main.rs. The `cmp` guard in the `build` case also turns a stale shared-target build into a FAIL, never a false PASS.
- Known risk 1 (order in range/provision.sh): the `seawall-range-broken` status entry is written after `systemctl try-reload-or-restart ssh` and before the helper install, which stays the last command (range/provision.sh lines 120-137), and it is limited to `debian-clean` (`$ID` from /etc/os-release, `SEAWALL_PLANTED=0`).
- Known risk 2 (`GIT_*` variables): scripts/check-integration.sh and scripts/tests/test_check_integration.sh both source scripts/lib/git-env.sh and call `clear_git_repo_env` before git, and `bash scripts/tests/test_check_integration.sh` passes all cases, the two `GIT_DIR` cases included. scripts/check.sh step 9 picks it up through its `scripts/tests/*.sh` loop.
- scripts/check-integration.sh: a missing, all-zero or unknown base is heavy; `range/down.sh` runs from the EXIT trap after a failed `up.sh` or `test-m1.sh` (down.sh exits 0 when up.sh's own cleanup already removed `<dir>/run`), and the console logs come from `<dir>/logs/`, or from `<dir>/run/` when down.sh failed, matching range/down.sh. Both scripts are committed with mode 100755.
- .github/workflows/integration.yml: `contents: read`, no secrets, GitHub-hosted `ubuntu-26.04` (as ci.yml and records.yml), `cancel-in-progress` only for `pull_request`, the udev rule of the task, the event base per event, and a PASS-line check on the last line. Rule 20: rustup 1.29.4 is the newest stable release today (release-stable.toml says 1.29.4), and `actions/checkout` v7.0.1 (sha 3d3c42e5, matching the tag) is the newest release.
- Documentation: AGENTS.md "The integration check", range/README.md, scripts/README.md, docs/dependencies.md, README.md and the three design edits agree with the code; the writing audit lists all four user-facing documents with the three skills each. No range host, user, folder or settings-file location appears in the diff.

### Triage

*   [1] [P2] PROPOSE FIX: the two `[⏳ ACK]` tags in the checklist (the `helper-fails` bullet of "How the test reaches each case" and the `range/test-m1.sh` change target) were settled by the range run of c214353 ("## Range run" lists `ok helper-fails` and `test-m1: PASS`). Fixed in this round: both are now plain statements that cite that run. The checklist is in the records folder, so no code after the reviewed head changes.
*   [2] [P2] PROPOSE FIX: the two `[⚠️ UNVERIFIED]` items (the `ovmf` file names and `/dev/kvm` on `ubuntu-26.04`), the CI run of the acceptance criteria and the versions in docs/dependencies.md wait for the first `integration` run, which starts only once the pull request opens. The checklist already plans it (the "CI run" change target and "## Handoff"), with a new diff-review round when a fix changes a file outside the records folder. Recorded in `followups.md` so that it is not lost.
*   [3] [P3] PROPOSE FIX: README.md line 47 says that the integration check runs on each change that touches more than the documentation, while scripts/check-integration.sh also counts `.claude/` as light. The round passed and rule 5 forbids a change outside the records folder after the reviewed head, so the fix goes to `followups.md`.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: c1f7fcf58fe4d7a1b376222475ffea0f743c8c24

[✅ LGTM]

[P3] docs/tasks/test-2341/egm_lite_checklist.md, the `scripts/check-integration.sh` item of the plan: it still says step 2 runs "`range/down.sh` from a trap on every exit", which the fix changed (no `down.sh` after a failed `up.sh`, and `FAIL setup` when `<dir>/run/` exists). "## Code-review fixes" records the change, so the plan line is only stale. Fix: append "after `up.sh` succeeded or was interrupted; `FAIL setup` when `<dir>/run/` exists" to that item, or point it at "## Code-review fixes".

[P3] scripts/tests/test_check_integration.sh line 7: the rewrapped header comment runs to about 130 columns, while the lines around it wrap near 100. Fix: rewrap it.

Checked and found sound:
- Finding 1 (renames): scripts/check-integration.sh line 48 runs `git diff --no-renames --name-only`, so a rename lists both the old and the new path, and a heavy old path makes the change heavy. The two new test cases (`src/keep.rs` to `docs/keep.rs` and to `src/keep.md`) use a 50-line file, so default rename detection would pair the paths without the flag. Both cases pass.
- Finding 2 (a failed `up.sh` stops another range): lines 83-87 fail with `FAIL setup` before the trap and before `rm -rf "$dir/logs"` when `<dir>/run` exists, so neither another run's machines nor its logs are touched. `finish` skips `down.sh` when `failed=up`. range/up.sh (lines 21-22, its own `on_exit` trap) runs `down.sh` on any failure after it created `run/`, and on HUP, INT or TERM. So a failed `up.sh` leaves no machine running, and its logs end up in `<dir>/logs/`, which `finish` prints. When `up.sh` fails before it creates `run/`, `<dir>/logs/` has already been removed, so no stale logs show. A signal during `up.sh` sets `failed=interrupted`, so `finish` still runs `down.sh`. Because the up-front check proved that `run/` was absent, that `run/` can only belong to this run.
- Tests: `bash scripts/tests/test_check_integration.sh` passes all 17 cases at c1f7fcf, including "a failing up.sh calls no other stub" and "an existing <dir>/run/ fails setup and calls no stub", which also checks that the existing file stays. `shellcheck` is clean on both scripts.
- Documentation: AGENTS.md "The integration check" and the header of scripts/check-integration.sh match the code (the renamed-file rule, the trap condition, `FAIL setup`). No other user-facing document describes the trap. The AGENTS.md edit needs no writing audit (rule 18 excludes AGENTS.md).
- Rule 8: both changed files were already listed under "## Gate changes", which still waits for the owner's `Accepted by:` line, as planned. The fix adds or updates no dependency (rule 20).
- The records (code-review.md, followups.md, the checklist handoff) hold no host, user or range folder.

### Triage

*   [1] [P3] PROPOSE FIX: the `scripts/check-integration.sh` item of the checklist plan still said that `range/down.sh` runs from a trap on every exit, which the code-review fixes changed. Fixed in this round: the item now says that the trap runs `range/down.sh` after `up.sh` succeeded or was interrupted, and that an existing `<dir>/run/` fails with `FAIL setup`. The checklist is in the records folder, so no code after the reviewed head changes.
*   [2] [P3] PROPOSE FIX: the header comment of scripts/tests/test_check_integration.sh line 7 runs to about 130 columns, while the lines around it wrap near 100. The round passed and rule 5 forbids a change outside the records folder after the reviewed head, so the fix goes to `followups.md`.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 3963af2e8dc4e20c26608982f573ccbaaa17ea42

[✅ LGTM]

Rebase round against the new origin/main (cfa11b7, "open task pull requests as drafts"). The diff file matches `git diff cfa11b7 HEAD` at the reviewed head 3963af2e8dc4e20c26608982f573ccbaaa17ea42 byte for byte.

What this round checked:

- The files that both sides touch merge into consistent text. AGENTS.md "The integration check" sits next to the new records.yml paragraph and the new draft rule of rule 7 and rule 8. scripts/README.md keeps the `merge.sh` draft wording of main, adds the `check-integration.sh` row, and the closing paragraph names all three workflows and keeps "The `records` job skips a draft pull request". docs/designs/seawall.md keeps the records.yml draft sentence of main.
- The draft flow of main and the new workflow work together. `integration.yml` runs on the default `pull_request` types, so a draft pull request gets its run on every push. `ready_for_review` does not change the head, so the run on the head that `scripts/merge.sh` `integration_state` reads (check name `integration`, path `.github/workflows/integration.yml`) already exists. The workflow and job names match what merge.sh looks for.
- The cancel note in `.claude/skills/task/SKILL.md` ("a newer push to `main` cancels a run on `main` that is still queued") matches the workflow's concurrency: `cancel-in-progress` is false for `push`, so GitHub replaces only a pending run.
- Known risks: the `seawall-range-broken` entry in range/provision.sh comes right before "Step 3, last: the helper", and the helper install is still the last command. `scripts/tests/test_check_integration.sh` passes all cases, the two `GIT_DIR` cases included.
- Checks run at the head: `bash scripts/tests/test_check_integration.sh` passes all cases. `shellcheck` is clean on the five new and changed shell files. `scripts/check_docs.py` reports 0 problems. `scripts/check.sh` step 9 picks the new test up through its `scripts/tests/*.sh` loop.
- Versions (rule 20): the rustup pin 1.29.4 and its SHA-256 match `static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init.sha256`. The checkout pin is the one in ci.yml. Earlier rounds already saw both pins.

[P3] docs/tasks/test-2341/egm_lite_checklist.md, the unchecked change targets (docs/dependencies.md and the CI run): the open checklist items (the CI run, the runner's package versions in docs/dependencies.md, and the two [⚠️ UNVERIFIED] tags on the `ubuntu-26.04` firmware paths and `/dev/kvm`) still wait for the first `integration` run of the pull request. That is expected at this step. The builder must not mark the task done until "## CI run" is filled in and the tags are resolved.

### Triage

*   [1] [P3] PROPOSE FIX: the open checklist items (the CI run, the runner's package versions in docs/dependencies.md and the two `[⚠️ UNVERIFIED]` tags) wait for the first `integration` run of the pull request. `followups.md` already holds this as the P2 entry from round 1, and this round adds a line there that the task is not done until "## CI run" is filled in and both tags are resolved. No file outside the records folder changes.

Final verdict: LGTM
