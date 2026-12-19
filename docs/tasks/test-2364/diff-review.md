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
