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
