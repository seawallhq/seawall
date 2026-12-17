# Checklist: M0-D Evidence crate: event format and chained writer

Macro task: 01a283af-7b0e-7dfa-8efd-5c97c9bc813a
Task id: test-2316
Branch: task/test-2316
Review baseline: e30ef4944adc199b884a0846dbd003abb95207d5
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Record", "Dependencies" and "Target Files to Create/Modify", "3. `crates/evidence/` (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (tests use temporary folders)

## Goal

Build the record in the `evidence` crate: the line format with its key order, the kinds and states, the SHA-256 chain, append with flush to disk, rotation by size and chain verification. A failed write returns an error, so the caller does not start the action.

## Checked on 2026-12-17

*   Newest stable releases on crates.io: `sha2` 0.11.3, `serde_json` 1.0.157 (it pulls `serde` 1.0.230).
*   In a scratch copy of the workspace with these two dependencies, `cargo generate-lockfile` with toolchain 1.100.1 locked 21 packages, and `cargo deny check` with the current `deny.toml` printed "advisories ok, bans ok, licenses ok, sources ok". So `deny.toml` does not change.
*   M0-A (TEST-2313) has merged to `main` (commit e30ef49). The placeholder crate `crates/evidence` exists there.

## Decisions the design leaves open

*   Rotation: the record is a directory of files named `evidence-NNNNNN.jsonl`, six digits, from `evidence-000001.jsonl`. The caller gives the size limit in bytes. Before an append, when the current file is not empty and the file size plus the new line passes the limit, the writer starts the next file. One line longer than the limit still goes into an empty file.
*   `seq` starts at 1 and grows by 1 for each line, across files.
*   `v` is 1.
*   `time` is a string that the caller gives. The crate adds no date dependency.
*   `state` is `null` for a kind with no states. `inputs` and `outputs` are JSON values. Inside them, keys come out in the sorted order of `serde_json`'s default map, which is fixed for the same value.
*   The writer opens the current file in append mode for each line, records the file length, writes the line with its line feed, calls `sync_data` and closes the file. When the append created the file (the first file of an empty record, or the next file at rotation), the writer also opens the record directory and calls `sync_all` on it, so the new directory entry is on disk too. It returns `Ok` only after these syncs succeed. On any error after the open, including the directory sync, it calls `set_len` back to the recorded length and syncs, then keeps its last fingerprint and `seq`, so the next append retries from the same chain state. When the file was empty before the append, the rollback removes the file and syncs the record directory instead, so the writer never appends to a file that has a higher-numbered file after it (code review, finding 1). When that rollback fails too, the writer is marked failed, and every later `append` returns `Err` until `Writer::open` runs again.
*   Torn tail: when the last file does not end with a line feed, `Writer::open` truncates it to its last line feed, or to length 0 when it has none, and calls `sync_all` on the file. When the last file is empty, it also removes a torn tail from the file before it. The bytes it removes belong to a line that `append` never acknowledged, so its action never started.
*   Empty last file: the highest-numbered file can be empty after `Writer::open` truncates a torn tail to length 0, after a rollback that failed to remove an empty file (the writer is then marked failed), or after a crash. A failed append into a file that was empty removes that file. `Writer::open` takes `seq` and the fingerprint from the last line of the highest-numbered file that has lines, and appends into the empty last file. `verify_chain` and `read_all` accept an empty last file. An empty file before the last file fails as malformed.
*   Directory contents: `Writer::open` creates a missing record directory and its missing parents one level at a time, and calls `sync_all` on the parent of each directory it creates. When it creates nothing, it still calls `sync_all` on the parent of the record directory, so a sync that failed in an earlier open is done again. `read_all` and `verify_chain` on a missing directory return an I/O error. On a directory with no files, `read_all` returns no lines, `verify_chain` returns 64 zeros and `Writer::open` starts at `seq` 0 and 64 zeros. Files whose names do not match `evidence-NNNNNN.jsonl` are ignored. The matching files must be numbered from `evidence-000001.jsonl` with no gap. A gap fails as malformed in `read_all`, `verify_chain` and `Writer::open`.
*   One writer per directory. The crate has no lock and no async code.

## Change targets

- [x] `crates/evidence/Cargo.toml` (modify): add `sha2 = "0.11.3"` and `serde_json = "1.0.157"` with its `float_roundtrip` feature, so that a float in `inputs` or `outputs` prints the same after a parse and the rebuilt line matches the written one (diff review round 1, finding 1). No dev-dependencies.
- [x] `Cargo.lock` (modify): regenerated by Cargo for the two dependencies.
- [x] `crates/evidence/src/event.rs` (create): `Kind` (`check`, `intent`, `outcome`, `refusal`, `approval`, `placed`, `removed`) and `State` (`finding`, `clean`, `not_checked`, `check_failed`, `applied`, `reversed`, `failed`, `unknown`), each with its wire name. `Kind::allows(Option<State>)` holds the table of the design: `check` takes one of its four states, `outcome` one of its four, every other kind `None`. `Event` holds the caller's fields: `installation`, `time`, `corr`, `kind`, `component`, `target`, `action`, `inputs`, `outputs`, `state`. The type of each key on the wire: `v` and `seq` are unsigned integers (`u64`). `installation` and `time` are strings. `kind` is a kind name. `corr`, `component`, `target` and `action` are a string or `null`, because an `approval` or a `refusal` can have no target. `inputs` and `outputs` are any JSON value. `state` is a state name or `null`. `prev` is 64 lower-case hexadecimal characters. A `to_line(seq, prev)` function writes the 13 keys in the design's order (`v`, `installation`, `seq`, `time`, `corr`, `kind`, `component`, `target`, `action`, `inputs`, `outputs`, `state`, `prev`) with no whitespace between tokens and without the line feed. Each value is encoded with `serde_json`, so strings are escaped as JSON requires. The key list is one constant that the reader also uses.
- [x] `crates/evidence/src/writer.rs` (create): `Writer::open(dir, max_bytes)` finds the highest-numbered file, removes a torn tail as above, and takes `seq` and the fingerprint from the last line of the highest-numbered file that has lines, or `seq` 0 and 64 zeros when no file has lines. It appends into an empty last file. `Writer::append(&Event)` rejects a state that the kind does not allow, rotates by size as above, writes, flushes and syncs, then returns the new line's fingerprint. On an error it rolls back as above. A writer marked failed returns `Err` at once. `fingerprint(line)` is the lower-case hexadecimal SHA-256 of the line without its line feed.
- [x] `crates/evidence/src/lib.rs` (modify): replace the placeholder. Crate docs, the `Error` type (I/O, a state that the kind does not allow, a malformed line, a broken chain with file and line number) with `Display` and `std::error::Error`, and the three functions of the design. The design's `append` is `Writer::append`, and the crate docs say so. `lib.rs` has no free `append` function. The other two are `read_all(dir)`, which returns the lines of every file in order as `serde_json::Value`, and `verify_chain(dir)`, which returns the last fingerprint. `verify_chain` checks for each line: it ends with a line feed, it parses as a JSON object with exactly the 13 keys and their types, `v` is 1, the state is one that the kind allows, and the line that `to_line` rebuilds from the parsed fields equals the raw line byte for byte, which covers key order, no whitespace and the encoding (`serde_json`'s `preserve_order` stays off), `seq` is the previous `seq` plus 1, and `prev` is the fingerprint of the previous line, across file boundaries, with 64 zeros for the first line of the first file. It reports the first failure with its file and line number.
- [x] `crates/evidence/tests/chain_tests.rs` (create): each test works in its own folder under `std::env::temp_dir()`, named with the process id and a counter, and removes it at the end. Cases:
    *   A written line has the keys in order, no whitespace between tokens and one line feed, compared with an exact expected string.
    *   A clean chain verifies and returns the last fingerprint.
    *   In a record of three lines: an edited second line fails, a removed second line fails, and the first two lines swapped fail. The chain cannot show an edit or a removal of the last line, so no case uses it.
    *   With a small size limit, the writer rotates into a second file. The second file's first `prev` is the fingerprint of the first file's last line, and the whole chain verifies.
    *   A writer opened again on that directory continues the chain.
    *   A state that the kind does not allow returns an error and writes nothing.
    *   A failed write returns an error. The test replaces the record directory with a regular file, so the open fails even for root, and checks that `append` returns `Err`. Then it puts the directory back, appends once more, and checks that the new line's `seq` follows the last good line and that `verify_chain` passes.
    *   A torn tail: the test appends bytes with no line feed to the last file. `Writer::open` removes them, the next append's `seq` and `prev` follow the last good line, and `verify_chain` passes.
    *   An empty last file: the test creates the next-numbered file empty. `read_all` and `verify_chain` accept it, and a writer opened again continues the chain into that file and the chain verifies.
    *   A float such as 985.6906946328695 in `outputs`: the chain verifies, and a writer opened again appends after that line.
    *   `Writer::open` on a record directory two levels below a missing folder creates all levels, and the chain verifies.
- [x] [seawall.md](../../designs/seawall.md) "Dependencies" (modify, rule 18): the `sha2` row and the `serde`, `serde_json` row get "Yes" and their versions (`sha2` 0.11.3, `serde_json` 1.0.157 with `float_roundtrip`, `serde` 1.0.230 through `serde_json`). "Questions that M0 answers" says "the two not yet checked".
- [x] [seawall.md](../../designs/seawall.md) "3. `crates/evidence/` (M0)" (modify, rule 18): the `lib.rs` line lists `read_all` and `verify_chain`, and says that the design's `append` is `Writer::append`. The `writer.rs` line names `Writer::open` and `Writer::append`.
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p evidence --locked` runs every case in `chain_tests.rs` and the unit tests, and all pass.
*   `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0.
*   `cargo deny check` prints "advisories ok, bans ok, licenses ok, sources ok".
*   `scripts/check_docs.py` passes for the changed Markdown.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   `scripts/verify_chain.py`, `docs/evidence-schema.md` and the test case "byte-for-byte agreement with `scripts/verify_chain.py` on a fixed sample" from design section "3. `crates/evidence/` (M0)" are not in this Macro task's file list. Another task adds them.
*   Unfinished actions (an intent with no outcome) and the `anchor` command belong to the gateway and the command line, not to this crate.
*   The chain cannot show a removed last line or a removed last file without a fingerprint kept off the machine. The design says so under "Tamper evidence".
*   `scripts/check.sh` already runs the cargo steps on the whole workspace, so it does not change.

Spec review: required

## Code-review fixes

- [x] Code review, finding 1 (important): a failed write into a new rotation file left it empty, and the writer went on appending to the file before it. In `crates/evidence/src/writer.rs`, `Writer::append` now removes a file that was empty before the failed append and syncs the record directory. `Writer::open` also removes a torn tail from the file before an empty last file. Unit tests `failed_write_into_a_new_file_removes_it` and `open_removes_a_torn_tail_before_an_empty_last_file` force a failed write with a test-only flag.

## Handoff

*   Step done: triage of diff review round 3 (fix-diff), LGTM. Its P3 is fixed in this checklist.
*   Head: the commit "docs: triage diff review round 3 of TEST-2316".
*   Last reviewed head: 40050937db86c372048d4fb9defdeb75d78f7cf9.
*   Next step: code-review tail step.
*   Files to read: this checklist, `code-review.md`, `diff-review.md`.

## Known risks

*   Spec review round 2, finding 1 [P1]: a file or directory that `append` or `Writer::open` creates is not durable until its directory is synced, so an intent line can be lost after a power loss although `append` returned `Ok`. The checklist now syncs the record directory after it creates a file, and the parent directory after it creates the record directory. No spec round checked this fix. A unit test cannot show a crash, so the diff reviewer checks it in the code.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
