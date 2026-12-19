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

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 05f7ecf34364d9b349edd38ec36ffdae26af27e6

[✅ LGTM]

Rebase round on the new origin/main 7835d0e (M3-I, TEST-2363, task 9), reviewed head 05f7ecf. The whole task diff was read. Task 9 changed the same files as this task: `scripts/check-integration.sh`, `scripts/tests/test_check_integration.sh`, `AGENTS.md`, `scripts/README.md` and `docs/designs/check_library.md`. Both sides are kept in each one. The `range-test` line runs after `test-m2.sh` and after task 9's `helper-test` step. The cargo stub is now a `case` on `STUB_FAIL`, so `STUB_FAIL=cargo` still fails only `helper-test`, and `STUB_FAIL=range-test` fails only the range-test call. The header comments, AGENTS.md "The integration check" step 2 and the scripts/README.md row describe both steps. At 05f7ecf these pass: `bash scripts/tests/test_check_integration.sh` (all cases), `shellcheck` on both scripts, `cargo test -p range-test --locked` (7 passed), `cargo clippy -p range-test --all-targets --locked -- -D warnings` on macOS, `cargo fmt --all --check`, `scripts/check_docs.py` (0 problems) and `xtask helper-build --check`. The direct dependencies (`russh` 0.66.2, `tokio` 1.54.2, `serde` 1.0.230, `toml` 1.2.3) are still the newest stable releases on `cargo search` today. The pre-rebase `integration` run of PR #53, at 8020fca, logged `ok refused-forced`, `range-test: PASS` and `check-integration.sh: PASS range`. The case took about 2 min 10 s, and the job took about 9 min.

[P2] docs/tasks/test-2364/egm_lite_checklist.md, "## Unverified blind-spot risks" (the three bullets): the three [⚠️ UNVERIFIED] tags are still there, and the Handoff says "Next: merge". The P2 of diff review round 1, finding [1], in followups.md asks for them to be resolved before merge. The evidence exists. The `integration` run at 8020fca shows exit 1 with `sudo: ` on stderr and exit 64 from the helper through the forced commands of both accounts (the case passed), the exit status and stderr arrived over russh, and the case took about 2 min 10 s, far below the 60-minute limit. Fix: record the run, the case's time and the result in the checklist, and turn each tag into a verified note. Take them from the `integration` run of the rebased head, which now also runs task 9's aarch64 tests in the same job, or from the run at 8020fca if no newer run exists.

[P3] docs/tasks/test-2364/followups.md, the third entry ("The next task that changes the workflow (task 9) adds it"): task 9 has merged as 7835d0e. The comment on `timeout-minutes: 60` in `.github/workflows/integration.yml` still names only "the aarch64 test build ..., the release builds of the M1 and M2 range tests and the range run", not the `range-test` release build. Fix: name the next task that changes the workflow (for example task 12 or CL2), or record that the comment stays as it is.

[P3] docs/tasks/test-2364/egm_lite_checklist.md, lines 6 and "## Dependency": "Review baseline: cfe74a9..." and "Task 9 ... whichever merges second rebases" describe the state before the rebase. The branch now starts at 7835d0e, after task 9. Fix: add one line that records the rebase onto 7835d0e and the merged files listed above. Also note that the owner's "Accepted by: owner" line comes after that rebase, so it covers the merged `scripts/check-integration.sh`.

### Triage

*   [1] [P2] PROPOSE FIX, fixed in this round in the records folder: confirmed. The `integration` run 50460614089 at 8020fca logged `ok refused-forced`, `range-test: PASS` and `check-integration.sh: PASS range`, and the case ran from 07:42:42 to 07:44:52 UTC, about 2 min 10 s. "## Unverified blind-spot risks" of [egm_lite_checklist.md](egm_lite_checklist.md) now records the run and the time, and its three tags are verified notes. No `integration` run of the rebased head 05f7ecf exists yet, so the notes cite the run at 8020fca. The round-1 P2 entry in [followups.md](followups.md) is marked closed.
*   [2] [P3] Written to [followups.md](followups.md): confirmed. Task 9 merged as 7835d0e, and the comment on `timeout-minutes: 60` still leaves out the `range-test` release build. The entry now names the next task that changes `.github/workflows/integration.yml`. This round changes nothing outside the records folder.
*   [3] [P3] PROPOSE FIX, fixed in this round in the records folder: confirmed. "## Dependency" of [egm_lite_checklist.md](egm_lite_checklist.md) now records the rebase onto 7835d0e, the files both tasks change, and that the owner's `Accepted by: owner` line came after the rebase. [followups.md](followups.md) holds the entry, marked closed.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: 540c56e3e59334b6f9c5428ef4cb7743b724f6eb

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 13 task commits with no changed added or removed line and no changed file header line.

*   Old base: 7835d0ebf1ae78d6e810b4d5f6ca19a6e1cb1437
*   Old head: ff4d3d5e76a88ad22977e8dea911335cd5aa2529
*   New base: 6ef2e6325eeeb6d660990967123d04f99aed0422
*   New head: 540c56e3e59334b6f9c5428ef4cb7743b724f6eb
*   Last reviewed head: 05f7ecf34364d9b349edd38ec36ffdae26af27e6
*   Range-diff file: rebase-clean-test-2364-round-4.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  7d00610 =  1:  b9e5798 docs: checklist of TEST-2364
     2:  5a2af1b =  2:  00337ed docs: triage of spec review round 1 of TEST-2364
     3:  76699c8 =  3:  0d499b8 docs: triage of spec review round 2 of TEST-2364
     4:  637e9e1 !  4:  34a5376 feat: seawall-range-test with refused-forced (TEST-2364)
     5:  a6532fb =  5:  be70d54 docs: writing audit placement in the checklist of TEST-2364
     6:  2cf0f9f =  6:  10ec715 docs: triage of diff review round 1 of TEST-2364
     7:  f68ee8a =  7:  6cc4352 docs: code review of TEST-2364
     8:  7195ce9 =  8:  14180de fix: code-review fixes of TEST-2364
     9:  3c07782 =  9:  06b5b7b docs: triage of diff review round 2 of TEST-2364
    10:  f9109c6 = 10:  32ad30b docs: code-review tail of TEST-2364
    11:  343661b = 11:  7df2caf docs: diff review verdict line (TEST-2364)
    12:  05f7ecf = 12:  9994bb7 docs: owner accepts the gate changes (TEST-2364)
    13:  ff4d3d5 = 13:  540c56e docs: triage of diff review round 3 of TEST-2364
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
