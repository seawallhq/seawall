# Diff review: TEST-2316

## Round 1

Reviewed head: 31ee9a01ee1710f885364d32b459d4dc0d698837

[P1] crates/evidence/Cargo.toml:10, crates/evidence/src/lib.rs:298-305 (parse_line), crates/evidence/src/event.rs:175-204 (to_line): a line that the writer itself wrote fails verify_chain when inputs or outputs hold a floating-point number. parse_line rebuilds the line from the parsed Value and asks for byte-for-byte equality. serde_json without its float_roundtrip feature parses floats on a best-effort basis that can be off by one ULP, and the shortest-form printer then prints a different number. I checked this with serde_json 1.0.157 in a scratch crate: for f64 values spread evenly over [0, 1000), 104146 of 1000000 failed print -> parse -> print (for example "985.6906946328695" came back as "985.6906946328696"). For random f64 bit patterns, 593094 of 2000000 failed. The effects: (a) verify_chain reports Malformed "not the canonical form of its fields" on a record that nobody changed. (b) Writer::open calls parse_line on the last line (writer.rs:94), so when that line holds such a float, open fails and nothing more can be appended, which blocks every later action. A duration or a measurement in outputs is enough to trigger it. Fix: turn on the feature with serde_json = { version = "1.0.157", features = ["float_roundtrip"] }. With that feature, the same 1000000 values all round-trip with 0 failures. Add a chain_tests case that appends an event with a float such as 985.6906946328695 in outputs, checks that verify_chain passes, and opens the writer again. Record the feature in the checklist and in the design's Dependencies row, which also tells the later scripts/verify_chain.py task about it. Another option is to have append reject non-integer numbers, but the design's inputs/outputs are free JSON, so the feature is the smaller change.

[P2] crates/evidence/src/writer.rs:51-58: Writer::open syncs only the immediate parent after create_dir_all. When create_dir_all creates more than one level, the entries of the higher levels are not synced, so the record directory can vanish after a power loss. This happens only on first setup. Also, when sync_dir(parent) fails, open returns Err but the directory stays, and the next open skips the parent sync because dir.exists() is now true. Fix: before the create, find the first ancestor that exists. Create the directories one level at a time, and sync each parent. Or always sync dir.parent() in open, which is cheap.

[P3] docs/designs/seawall.md:349 ("Questions that M0 answers"): "confirmation of the five not yet checked" no longer matches the Dependencies table. After this change, only the toml and clap rows say "No". Fix: say "the two not yet checked", or drop the count.

Notes (no finding):
- Known risk (directory durability): the code covers it. When an append starts from an empty file (a new file, or a rotation file emptied by a rollback), append syncs the record directory (writer.rs:150-158). It rolls back with set_len and sync_all on any error after the open, and it marks the writer failed when the rollback fails. Open syncs the parent when it creates the record directory, with the caveat in the P2 above.
- Versions: Cargo.lock resolves sha2 0.11.3, serde_json 1.0.157 and serde 1.0.230. These are the newest stable releases on crates.io today.
- The required test cases are present: an edited line, a removed line, swapped lines, continuation across two files, reopening, a state that the kind does not allow, a failed write, a torn tail and an empty last file. The expected line string matches the design's key order.

### Triage

*   [1] [P1] PROPOSE FIX: confirmed. A new test that appends an event with 985.6906946328695 in `outputs` failed with `Malformed` "not the canonical form of its fields" before the fix. `crates/evidence/Cargo.toml` now turns on the `float_roundtrip` feature of `serde_json`, and the test passes: the chain verifies and a writer opened again appends after that line. `Cargo.lock` does not change, because it does not record features. The checklist and the design's Dependencies row name the feature.
*   [2] [P2] PROPOSE FIX: trivial and clearly right, so it is fixed in this round and not in `followups.md`. `Writer::open` now creates the missing directories one level at a time and syncs the parent of each one it creates. When it creates nothing, it still syncs the parent of the record directory, so a sync that failed in an earlier open is done again. A new test opens a record two levels below a missing folder.
*   [3] [P3] PROPOSE FIX: trivial and clearly right. "Questions that M0 answers" now says "the two not yet checked", matching the `toml` and `clap` rows.

Final verdict: findings 3

## Round 2

Reviewed head: 1756f358bcf43d4cb45c7306019e1c21c2a4acc9

[✅ LGTM]

[P2] crates/evidence/tests/chain_tests.rs:212-234 and crates/evidence/src/writer.rs:129-135: the failed-write test makes `append` fail at the `fs::metadata` call (writer.rs:118-122), before any file is opened. No test reaches the rollback path: a write, `sync_data` or directory-sync error after the open, the `set_len` back to `start_len`, and the `failed` flag that blocks later appends. The code is correct as read, and the checklist's test list matches what was built, so this does not block. Fix (follow-up): move the body of `write_line` behind a small private seam, for example a `#[cfg(test)]` hook that fails after `write_all`. Then add a unit test in `writer.rs` that checks three things: the file length is back to the length before the append, a retry gets the same `seq` and `prev`, and a failed rollback makes every later `append` return `Err` until `Writer::open` runs again.

Notes on the checks done (no finding):
- Known risk "directory sync after a create" is handled in the code. `append` calls `sync_dir` on the record directory whenever the opened file was empty (writer.rs:128-150), which covers the first file and each rotation file, and it rolls back when that sync fails. `create_dirs` (writer.rs:183-205) syncs the parent of each directory it creates and, when it creates none, the parent of the record directory.
- Key order, no whitespace and one line feed: `Event::to_line` (crates/evidence/src/event.rs:175-204) and the exact-string test (chain_tests.rs:77-93). The edited, removed and swapped-line tests and the two-file continuation test are present, and `verify_chain` rebuilds each line byte for byte (crates/evidence/src/lib.rs:303).
- Versions (rule 20): `sha2` 0.11.3 and `serde_json` 1.0.157 match the newest stable releases on crates.io on the date of the reviewed head (2026-12-17), and Cargo.lock resolves the same versions.
- The design edits in docs/designs/seawall.md ("Dependencies", "Questions that M0 answers", "3. `crates/evidence/` (M0)") match the code. Two rows (`toml`, `clap`) remain "No", which matches "the two not yet checked".
- `cargo test -p evidence --locked` (16 passed), `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo fmt --all --check` pass at head 1756f358bcf43d4cb45c7306019e1c21c2a4acc9.

### Triage

*   [1] [P2] PROPOSE FIX: confirmed. In `failed_write_returns_an_error_and_the_chain_goes_on` (`crates/evidence/tests/chain_tests.rs`), the record directory is replaced by a regular file, so `fs::metadata` in `append` (`crates/evidence/src/writer.rs`) returns an error before `OpenOptions::open` runs. The rollback with `set_len` and the `failed` flag are not reached by any test. The code is correct as read and the acceptance criterion holds, so the fix (a test-only failure hook in `write_line` and a unit test of the rollback) goes to `followups.md`. This round changes nothing outside the records folder.

Final verdict: LGTM

## Round 3 (fix-diff)

Reviewed head: 40050937db86c372048d4fb9defdeb75d78f7cf9

[✅ LGTM]

[P3] docs/tasks/test-2316/egm_lite_checklist.md, bullet "Empty last file" (line 29): it still says "a failed write into a new rotation file ... leaves the highest-numbered file empty". After this fix, `Writer::append` removes a file that was empty before a failed append (crates/evidence/src/writer.rs:139-143). An empty last file can now come only from a torn-tail truncation to length 0 in `Writer::open`, from a failed removal (the writer is then marked failed), or from a crash. Fix: reword the bullet to name those causes, and drop "a failed write into a new rotation file".

Notes on the checks done (no finding):
- The finding from code-review.md is fixed. When `start_len == 0`, the rollback drops the handle, calls `remove_file` and syncs the record directory (writer.rs:139-143). `self.file_no` stays unchanged, so the next append that fits goes into the file that is still the last file. When the removal or the directory sync fails, `failed` is set and every later append returns `Err` (writer.rs:110-114, 148-150). The same path also covers an existing empty last file and the first file of an empty record: the next append's `fs::metadata` sees NotFound, takes length 0 and creates the file again.
- `Writer::open` (writer.rs:71-74) first removes a torn tail in the last file. When that file is then empty (also after a failed removal that left a partial line), it removes a torn tail in the file before it. That order is right. A file before an empty last file always held complete lines, because rotation needs `current_len > 0`. So the second truncation cannot leave two empty files, and the existing "empty file before the last file" error stays unreachable.
- Tests: `failed_write_into_a_new_file_removes_it` and `open_removes_a_torn_tail_before_an_empty_last_file` cover the two changes. The `#[cfg(test)]` field and hook are test-only and do not change release builds. Each test uses its own folder under `std::env::temp_dir()` and removes it. The hook fails before `write_all`, so the `set_len` rollback of a non-empty file is still not reached by any test. followups.md already records this as the round 2 P2, so it is not raised again.
- The checklist "Decisions" bullets on rollback and torn tail, the "Code-review fixes" item, and the `Writer::open` doc comment (writer.rs:49-52) match the code. The design (docs/designs/seawall.md, lines 397-399) describes nothing that this fix changes.
- No dependency changed, so rule 20 does not apply.
- At head 40050937db86c372048d4fb9defdeb75d78f7cf9: `cargo test -p evidence --locked` passes (18 tests), `cargo clippy --workspace --all-targets --locked -- -D warnings` reports no issues, and `cargo fmt --all --check` is clean.

### Triage

*   [1] [P3] PROPOSE FIX: confirmed. `Writer::append` (`crates/evidence/src/writer.rs`) removes a file that was empty before a failed append, so the "Empty last file" bullet of `egm_lite_checklist.md` no longer matched the code. Trivial and clearly right, so it is fixed in this round and not in `followups.md`: the bullet now names a torn-tail truncation to length 0, a rollback that failed to remove the file, and a crash. The fix is in the records folder only, so no code changed after the reviewed head.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: 9052a8a3899cc396741402e7fbdfafdd62d05d95

[✅ LGTM]

Clean-rebase claim checked at the reviewed head 9052a8a3899cc396741402e7fbdfafdd62d05d95:
- Running the same git range-diff in the worktree gives output identical to the range-diff file. All 11 task commits pair as "=". There are no unpaired commits, and no changed added, removed or file-header lines.
- The new head equals the reviewed head, which is HEAD of the worktree. The new base 972b97b equals origin/main and the merge base of the head.
- The last reviewed head 4005093 is an ancestor of the old head 506adc9. git diff --name-only between them lists only records files: docs/tasks/test-2316/code-review.md, docs/tasks/test-2316/diff-review.md and docs/tasks/test-2316/egm_lite_checklist.md. No unreviewed code.
- The base moved by AGENTS.md (a link in rule 19), CONTRIBUTING.md, README.md, SECURITY.md and docs/tasks/test-2314/*. None of these touch crates/evidence or the workspace manifests. `cargo test -p evidence` at the head passes (18 tests, 3 suites).

No findings.

### Triage

No findings. The reviewer confirmed the rebase onto main is clean: every task commit pairs in the range-diff and `cargo test -p evidence` passes at the reviewed head.

Final verdict: LGTM
