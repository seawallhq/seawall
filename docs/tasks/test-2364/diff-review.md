# Diff review: TEST-2364

## Round 1

Reviewed head: 46d7b01afa44297c924616dff5e9f07ac57e841c

[✅ LGTM]

Checked at head 46d7b01: `cargo test -p range-test --locked` (7 passed), `cargo clippy -p range-test --all-targets --locked -- -D warnings` on macOS (clean), `bash scripts/tests/test_check_integration.sh` (all cases pass), `scripts/check_docs.py` (0 problems). `cargo search` on 2026-12-19: russh 0.66.2, tokio 1.54.2, serde 1.0.230 and toml 1.2.3 are the newest stable releases, so rule 20 holds. `expected()` matches `helper/sudoers.d/seawall`, including the rules with no wildcard for a mode word alone. `check-integration.sh` runs `cargo` after `cd "$root"`, so `-p range-test` resolves in the workspace. russh 0.66.2 sends CHANNEL_CLOSE back when the server closes a channel, so running one channel at a time over each session does not use up sshd's MaxSessions.

[P2] docs/tasks/test-2364/egm_lite_checklist.md, "Unverified blind-spot risks" and "Deferred empirical tests": all three [⚠️ UNVERIFIED] tags are still open, and no record shows the range run. These are the `sudo -n` exit 1 with a `sudo: ` stderr through the forced command, the russh exit status before the close, and the time of the case. The checklist also says that the time of the case goes into the diff-review round. No case in crates/range-test/src/main.rs has run on real machines yet. Its new account and mode pairs (inspect cases sent as `seawall-write`, apply/confirm/reverse cases sent as `seawall-read`) and the planted machines are covered by no earlier range test: `test-m2.sh` sends each case only as the account that owns the mode, and only to clean machines. Fix: before merge, do the range run or the pull request's `integration` run. Record `ok refused-forced`, `range-test: PASS` and the time of the case. Then resolve the three tags, or move any that stay open to "## Known risks".

[P3] AGENTS.md:77: "`scripts/tests/test_check_integration.sh` checks both steps with stub range scripts". The test now stubs `cargo` too. Fix: write "with stub range scripts and a stub `cargo`".

[P3] crates/range-test/src/main.rs:78-85 (`check_run_folder`): on Linux, `File::open` succeeds on a directory. So a run folder where `read_key` is a directory passes the usage check and fails later in `load_key` with exit 1 instead of exit 2. Fix: also require `metadata().is_file()`, or leave the code and drop "readable file" from the README's exit-2 row.

### Triage

*   [1] [P2] PROPOSE FIX (follow-up): confirmed. No range run and no `integration` run of the pull request has run `refused-forced` yet, so the three [⚠️ UNVERIFIED] tags of [egm_lite_checklist.md](egm_lite_checklist.md) stay open. This round changes nothing after the reviewed head. The `integration` run of the pull request, before merge, records `ok refused-forced`, `range-test: PASS` and the time of the case, and then resolves the three tags or moves those that stay open to "## Known risks". [followups.md](followups.md) holds the item.
*   [2] [P3] Written to [followups.md](followups.md): confirmed. [AGENTS.md](../../../AGENTS.md) line 77 says "with stub range scripts", and [scripts/tests/test_check_integration.sh](../../../scripts/tests/test_check_integration.sh) lines 38 to 40 add a stub `cargo` first on `PATH`.
*   [3] [P3] Written to [followups.md](followups.md): confirmed. `check_run_folder` in [crates/range-test/src/main.rs](../../../crates/range-test/src/main.rs) checks each run file only with `std::fs::File::open`, which succeeds on a directory on Linux, so such a run folder fails later with exit 1 instead of exit 2.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: e837f5e23dbf017b733502c5d41a02dafbfd6a4e

[✅ LGTM]

Checked at head e837f5e: `cargo test -p range-test --locked` (7 passed) and `cargo fmt -p range-test --check` (clean). `check_run_folder` in crates/range-test/src/main.rs:79-92 now opens each run file and then requires `metadata().is_file()`, so a directory named `scope.toml`, `read_key` or `write_key` gets the usage error and exit 2. That matches the exit-2 row at crates/range-test/README.md:23. `metadata` follows symlinks, so a symlink to a regular file still passes, as `File::open` already allowed. The unit test `a_run_folder_needs_its_three_files` adds the directory case. The AGENTS.md:77 edit ("with stub range scripts and a stub `cargo`") is accurate. AGENTS.md is outside the writing-audit scope of rule 18, so it needs no audit entry.

[P3] docs/tasks/test-2364/diff-review.md, Round 1 triage items [2] and [3], and docs/tasks/test-2364/code-review.md, triage items 1 and 2 (also "## Code-review fixes" in egm_lite_checklist.md): these say the round-1 P3 findings were written to `followups.md`, and that the fixes "close" those entries. docs/tasks/test-2364/followups.md has no such entries. It holds only the two spec-review P3 items, the spec-review P2 and the round-1 P2 [1]. Fix: in the triage, say the two P3s were fixed in "fix: code-review fixes of TEST-2364" (e837f5e) instead of "Written to followups.md", and drop the "Closes ... in followups.md" clauses. Or add the two entries to followups.md marked as closed.

### Triage

*   [1] [P3] PROPOSE FIX, fixed in this round in the records folder: confirmed. Commit e837f5e removed the two round-1 P3 entries (findings [2] and [3]) from [followups.md](followups.md), so the "Written to followups.md" lines of round 1, the "closes ... in followups.md" clauses of [code-review.md](code-review.md) and "## Code-review fixes" of [egm_lite_checklist.md](egm_lite_checklist.md) point at entries that were gone. This round takes the reviewer's second fix: [followups.md](followups.md) has both entries again, each marked closed by e837f5e. The fix changes only the records folder and leaves code-review.md as it is, since only the code-review steps write it.

Final verdict: findings 1 P3
