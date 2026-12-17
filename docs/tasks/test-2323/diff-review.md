# Diff review: TEST-2323

## Round 1

Reviewed head: 723a503bd3b7e5c5462fc553f013588e35111a12

[P1] crates/cli/src/main.rs, `create_dir` (lines 792-801) and its call in `write_install` (lines 700-701): the rollback misses a key folder when `fchown` or `fchmod` fails. `create_dir` makes the folder with `DirBuilder::create` and then calls `fchown` and `fchmod`. `write_install` pushes `Created::Dir(folder)` only after `create_dir` returns `Ok`. So when `fchown` fails, the folder `<keys>/gw` (or `<keys>/exec`) exists but is not in `created`, and the rollback leaves it behind. A plausible case: `seawall init` run by a user who is not root, with real service users and a writable `--keys` folder. `fchown` to `seawall-gw` fails with EPERM, the run exits 1 with `io_error`, and the empty `<keys>/gw` stays. Every rerun then refuses with `already_initialised` because `<keys>/gw` exists. That breaks the checklist decision "When a step fails after something was created, `init` removes what this run created ... so a rerun starts clean", and the design line "A failed step removes what the run created". `create_dirs` (lines 774-789) has the same gap for the folders it makes (a failed `fchmod`). `create_file` gets it right: it records the file straight after the open. Fix: record the folder as soon as `DirBuilder::create` succeeds. For example, pass `created` into `create_dir` and push `Created::Dir` before `File::open`, `fchown` and `fchmod`, or push it at the call site when `create` succeeded and only the later steps failed. Remove the later pushes. Add a test that makes the owner step of a key folder fail, then checks that `<keys>/gw` is gone and that a rerun succeeds. For a user who is not root, one way is a `--gateway-user` that names another existing user, such as `root` or `nobody`. Skip the test when it runs as root.

[P3] crates/cli/src/main.rs, `exchange` (lines 440-447): `line.len() as u64 + 1 >= MAX_RESPONSE` also calls a response of exactly `MAX_RESPONSE - 1` bytes with no line feed, followed by a close, `TooLong`. In that case the gateway closed the connection before it answered. Fix: use `line.len() as u64 >= MAX_RESPONSE`. The reader is limited by `take(MAX_RESPONSE)`, so only a full read means the limit was hit.

### Triage

*   [P1] `create_dir` rollback gap: PROPOSE FIX, applied. `create_dir` now takes `created` and records the folder straight after `DirBuilder::create`, before `File::open`, `fchown` and `fchmod`. The later pushes in `write_install` and `create_dirs` are gone. `evidence export` passes its own list and removes its folder when a later step fails. The new test `init_rolls_back_a_key_folder_whose_owner_step_fails` runs `init` with `--gateway-user root` as a user who is not root, checks the `io_error`, checks that `keys/gw` and the other files are gone, and checks that a rerun succeeds. It fails on the reviewed head and passes now. It is skipped as root.
*   [P3] `exchange` length test: CONTEST. `line.pop()` runs before the length test whatever the last byte is, so on a read with no line feed the length is one byte shorter than what was read. A read of exactly `MAX_RESPONSE` bytes leaves `MAX_RESPONSE - 1` bytes, and `+ 1 >= MAX_RESPONSE` holds. A read of `MAX_RESPONSE - 1` bytes followed by a close leaves `MAX_RESPONSE - 2` bytes, the test fails, and the CLI reports that the gateway closed the connection. The proposed `line.len() as u64 >= MAX_RESPONSE` would never hold after the pop, so a response over the limit would be reported as a closed connection. Recorded under "Contested findings" in the checklist.

Final verdict: findings 1 P1, 1 P3

## Round 2

Reviewed head: 474629da44a7ca143e00e9700d7ef40008ad96d6

[✅ LGTM]

Scope of this round: the whole task diff against the merge base 3ab0a5f969ea06ecd7f33efba7ad8c6f49034154 (the diff file matches `git diff` of the merge base byte for byte), at the reviewed head 474629da44a7ca143e00e9700d7ef40008ad96d6.

What I checked:

*   The round 1 rollback fix in crates/cli/src/main.rs (`create_dir`, about lines 790 to 810): each folder is now pushed to `created` straight after `DirBuilder::create` and before `File::open`, `fchown` and `fchmod`, so a failed owner or mode step leaves the folder for the rollback. `create_dirs` and the key folders both go through it, and `evidence_export` removes its folder when a later step of `create_dir` fails. The new test `init_rolls_back_a_key_folder_whose_owner_step_fails` in crates/cli/tests/cli_tests.rs makes `fchown` fail with `--gateway-user root` as a non-root user, checks that `keys/gw` and every file are gone and that a rerun succeeds, and is skipped as root.
*   `init`: users are looked up first, the `already_initialised` check covers the five paths of the checklist, files use `create_new` with `fchown` then `fchmod` and `sync_all`, the installation file goes last, the reverse-order rollback removes files before their folders, and the record fingerprint is 64 zeros only for a missing folder. JSON has `error` null and `detail` for a record that does not verify, with exit 0, as the checklist says.
*   `scope check` against the gateway in crates/gateway/src/main.rs (`refuse`, `record_failed`, `scope_check`, `check_targets`): every response shape the gateway sends (refusal with fingerprint, `record_failed` without one, `ok` true with an empty `targets` array, items with `"reason":null` and their own fingerprint) passes `parse_scope_response` and renders with the exit code of the checklist. The contested `MAX_RESPONSE` length test is not raised again.
*   The evidence commands: the one retry after 100 ms, the export folder at 0700 emptied before its retry and removed on failure, and the anchor written to `<file>.tmp`, synced, renamed and the parent synced.
*   Tests cover every case of the checklist, use only folders under the system temporary folder, a fake socket of their own and keys they make, and never the real paths.
*   Rule 20: `clap` 4.6.10, `ssh-key` 0.7.0, `rand` 0.10.5, `nix` 0.32.0 and `serde_json` 1.0.157 are each the newest stable release on crates.io on 2026-12-17, the commit date of the reviewed head, and `Cargo.lock` resolves those versions.
*   Documentation: the design's "Dependencies" table, "Record" ("Tamper evidence"), "7. `crates/cli/`", docs/evidence-schema.md "Anchor file" and helper/install.md "What you need" match the code. No other Markdown file still calls these commands a later task's work.
*   The checklist has no lingering `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag, and `check.sh: PASS 474629da44a7ca143e00e9700d7ef40008ad96d6` is the last line of the check log of this head.

No P0, P1, P2 or P3 findings.

### Triage

None: the reviewer raised no P0, P1, P2 or P3 findings.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 9244ed2afe942176734024e13fb1dd449e56bf0d

[✅ LGTM]

Clean claim checked in the worktree:
- I reran git range-diff --creation-factor=100 3ab0a5f969ea06ecd7f33efba7ad8c6f49034154..d4ccbaf77dbe3408ed2b084a8b712b1bdbde23cb 39735502b2271fca1f1a506c6c9f6753ae25527c..9244ed2afe942176734024e13fb1dd449e56bf0d. Its output matches the range-diff file; the only difference is the trailing newline.
- All 8 task commits are paired as "=". No commit is unpaired, and no pair shows a changed added or removed line, a changed file header, or a changed hunk header or context line. Both ranges have 8 commits.
- The new head 9244ed2afe942176734024e13fb1dd449e56bf0d equals the reviewed head and the worktree HEAD. The tree is clean.
- The last reviewed head 474629da44a7ca143e00e9700d7ef40008ad96d6 is an ancestor of the old head d4ccbaf77dbe3408ed2b084a8b712b1bdbde23cb. git diff --name-only between them lists only docs/tasks/test-2323/ files (code-review.md, diff-review.md, egm_lite_checklist.md, followups.md), so the old head holds no unreviewed code.
- The old base is an ancestor of the new base, the new base is the merge base of the new head and main, and the new base is an ancestor of the current origin/main.

No findings.

### Triage

None: the round has no findings. The reviewer checked the clean claim of the rebase and found it clean.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: 217aa0b2e384fd2ffc5ca55fca2e4ab5e45abd3a

[✅ LGTM]

Clean-rebase check for the (rebase) round at reviewed head 217aa0b2e384fd2ffc5ca55fca2e4ab5e45abd3a:

- I re-ran `git range-diff --creation-factor=100 39735502b2271fca1f1a506c6c9f6753ae25527c..3ff1df8e7a1cc705dd8a7eabd5806bc62ec9d449 c2f6a2eef4c00c3e75bef9ef9c26843820a300bd..217aa0b2e384fd2ffc5ca55fca2e4ab5e45abd3a` in the worktree. Its output matches the range-diff file line for line, apart from a final newline.
- All 9 task commits pair as `=`. No commit is unpaired (`<` or `>`). No pair shows a changed added or removed line, a changed file header, a changed hunk header or a changed context line.
- Both ranges have 9 commits. The old base is an ancestor of the new base, and the new base is the merge base of the new head and `origin/main` (c2f6a2eef4c00c3e75bef9ef9c26843820a300bd).
- The new head 217aa0b2e384fd2ffc5ca55fca2e4ab5e45abd3a is the reviewed head and the worktree `HEAD`. The tree is clean, so no commit comes after the rebase.
- The last reviewed head 9244ed2afe942176734024e13fb1dd449e56bf0d is an ancestor of the old head 3ff1df8e7a1cc705dd8a7eabd5806bc62ec9d449. `git diff --name-only` between them lists only `docs/tasks/test-2323/diff-review.md` and `docs/tasks/test-2323/egm_lite_checklist.md`, both in the records folder, so the old head holds no unreviewed code.
- The rebase adds or updates no dependency pin, so rule 20 does not apply.

No findings.

### Triage

None: the round has no findings. The reviewer checked the clean claim of the rebase and found it clean.

Final verdict: LGTM

## Round 5 (rebase)

Reviewed head: ec6bbd68a6d547895d3db6a7a60451ef8d1e9a79

[✅ LGTM]

Clean-rebase check of the (rebase) round at the reviewed head ec6bbd68a6d547895d3db6a7a60451ef8d1e9a79:

- I reran `git range-diff --creation-factor=100 c2f6a2eef4c00c3e75bef9ef9c26843820a300bd..d1dffc7ae66ca882d89a5816427ab383ab2b578d 7e00a9895d09b627250b5fe6cfb84e2dabe3e0bd..ec6bbd68a6d547895d3db6a7a60451ef8d1e9a79` in the worktree. Its output is byte-identical to the range-diff file of this round.
- All 10 task commits pair as `=`. No commit is unpaired, and no pair shows a changed added or removed line or a changed file header line. Both ranges hold 10 commits.
- The new head, ec6bbd68a6d547895d3db6a7a60451ef8d1e9a79, equals the reviewed head and the worktree HEAD. The tree is clean. The new base, 7e00a9895d09b627250b5fe6cfb84e2dabe3e0bd, is the current `origin/main` and the merge base of the new head.
- The last reviewed head, 217aa0b2e384fd2ffc5ca55fca2e4ab5e45abd3a, is an ancestor of the old head, d1dffc7ae66ca882d89a5816427ab383ab2b578d. Between them, `git diff --name-only` lists only `docs/tasks/test-2323/diff-review.md` and `docs/tasks/test-2323/egm_lite_checklist.md`, both in the records folder. The old head holds no unreviewed code.

No findings.

### Triage

None: the round has no findings. The reviewer checked the clean claim of the rebase and found it clean.

Final verdict: LGTM
