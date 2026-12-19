# Checklist: record version 2 (CL1 task 1)

Macro task: 01a28d90-a6a3-70c2-9d68-ae6ae680d7b1
Task id: test-2369
Branch: task/test-2369
Review baseline: 1678adaced2126eb8710541ec8b8776680d27b14
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, AN1, DOC1, the atomic mark), "Order and dependencies", "Shared interfaces and where they are first defined" (record version 2), "CL1 Approver-signed plans and record version 2" ("Pass when": `lines_are_checked_under_their_own_version` and the mixed sample, "Tasks." task 1), "Record" (all of it), "Approver-signed plans" (the reasons of the gateway and of the helper), "Threat model" (no row changes in this task)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 3 `test`, step 7 `docs`, step 9 the shell tests), "The integration check" (a heavy change: the range runs `range/test-m1.sh` and `range/test-m2.sh`, which call `scripts/verify_chain.py`), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: the design marks this task atomic), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit)

## Goal

Move the record to version 2, as CL1 task 1 and "Record" of the design give it. Each line keeps its own version in `v`. The writer writes new lines as version 2 and goes on from a record whose last line is version 1. The Rust reader and `scripts/verify_chain.py` accept every `v` from 1 to 2 and check each line's kind and state under the table of its own version. The 13 keys and the chain do not change. The current sample is frozen as the version 1 sample, and a mixed sample shows a version 1 record continued with version 2 lines.

## Dependency

CL0 (M3) is merged: its last task, M3-K (TEST-2365), merged as 1678ada, the review baseline. The branch starts at 1678ada with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **Constants.** `crates/evidence/src/event.rs`: `pub const VERSION: u64 = 2` (the version of new events) and `pub const MIN_VERSION: u64 = 1`. `crates/evidence/src/lib.rs` re-exports `MIN_VERSION` beside `VERSION`.
*   **`Event.version`.** `Event` gets `pub version: u64`. `to_line` writes `self.version` in `v` instead of the constant, so a later slice can write version 3 lines beside older ones. The reader sets it to the line's `v`. The crate has no `Event::new`: every caller builds `Event` as a struct literal, and a constructor with the ten caller fields breaks clippy's argument limit. So each struct literal sets `version: VERSION` (or `evidence::VERSION`), which is what the design's "set to `VERSION` by `Event::new`" asks for new events. The literals outside the crate are listed in the change targets. They are a one-line addition each, because the field is required.
*   **Kinds.** Version 2 has the 8 kinds of version 1 (`check`, `intent`, `outcome`, `refusal`, `approval`, `placed`, `removed`, `control`) and the new `run`, `read`, `exception` and `data_import`: 12 in all. The design's "the 7 of version 1" predates `control`, which version 1 already has in the code, in `docs/evidence-schema.md` and in `scripts/verify_chain.py`. `Kind` gets `Run`, `Read`, `Exception` and `DataImport` (wire names `run`, `read`, `exception`, `data_import`). `Kind::exists_in(version) -> bool`: the 8 old kinds for versions 1 and 2, the 4 new ones for version 2 only, and no kind for a version outside `MIN_VERSION..=VERSION`.
*   **States.** `State` gets `NotStarted`, `WatchPassed` and `WatchFailed` (wire names `not_started`, `watch_passed`, `watch_failed`), outcome states of version 2 only. `Kind::allows(version, state)` replaces `Kind::allows(state)`: `check` takes its 4 states in both versions, `outcome` its 4 states in version 1 and those 4 plus the 3 new ones in version 2, every other kind `null` only, and nothing is allowed for a kind that does not exist in the version. Only `check` and `outcome` lines carry a state, so the 4 new kinds take `null`.
*   **Reasons.** `event.rs` gets `pub const REASONS: [&str; N]`, the reasons of version 2 in `outputs.reason` from "Record", "Reasons", with the signature reasons of "Approver-signed plans" spelled out: `signature_missing`, `plan_malformed`, `plan_mismatch`, `host_key_mismatch`, `approvers_file_invalid`, `key_unknown`, `key_not_yours`, `key_revoked`, `signature_invalid`, `plan_replayed` (`plan_expired` is already in the list). Each reason appears once (`owner_lookup_failed` is named twice in the design). The reader and the Python verifier do not check `outputs`, as in version 1 ("What the verifier does not check"): the first slice's gateway writes reasons of its own in `outputs`, and later milestones document the fields they write. A test checks that every reason of `REASONS` is in `docs/evidence-schema.md`, so the list and the document agree.
*   **Reader.** `parse_line` refuses a `v` outside `MIN_VERSION..=VERSION` with "v is <v>, not from 1 to 2", a kind that does not exist in the line's version with "kind <k> does not exist in version <v>", and a state with "kind <k> does not allow state <s> in version <v>". The canonical check rebuilds the line with its own `version`, so it still covers every byte. `verify_chain`, `read_chain` and `read_all` need no other change.
*   **Writer.** `Writer::append` refuses an event whose `version` is outside `MIN_VERSION..=VERSION`, whose kind does not exist in its version, or whose kind does not allow its state in its version, before it writes. `Error::StateNotAllowed` gets a field `version: u64`, and its text names the version. The command line matches the variant with `{ .. }`, so `crates/cli/src/record.rs` does not change. `Writer::open` already reads the last line through `parse_line`, which accepts version 1, so it goes on from a version 1 chain: the next line has the next `seq` and the fingerprint of the version 1 line in `prev`, and the version of the new event in `v`.
*   **The version 1 sample.** `git mv` of `tests/sample/record/` and `tests/sample/last-fingerprint` to `tests/sample/v1/record/` and `tests/sample/v1/last-fingerprint`, bytes unchanged. `sample_written_by_the_crate` becomes `v1_sample_written_by_the_crate`: the same seven events with `version: 1`, written and compared byte for byte. It never rewrites the frozen sample, also under `EVIDENCE_BLESS=1`. `sample_verified_by_the_crate` and `read_chain_agrees_with_read_all_and_verify_chain_on_the_sample` read `v1/`.
*   **The mixed sample.** `tests/sample/mixed/record/` and `tests/sample/mixed/last-fingerprint`. The test `mixed_sample_written_by_the_crate` copies the files of `v1/record/` into a temporary folder, opens the version 2 writer there with the sample's size limit, and appends version 2 events: one of each new kind (`run`, `read`, `exception`, `data_import`), an `outcome` with each new state, and a `check` and an `approval` with version 2 fields in `outputs` (`approval`: `key_id`, `key_fingerprint`, `block_sha256`, `signature`, `watch_hours`). It compares every file with `mixed/record/` byte for byte, and the last fingerprint. Under `EVIDENCE_BLESS=1` it writes the files and the fingerprint into `mixed/`. The first files of `mixed/record/` are those of `v1/record/`, and the test asserts that they stay equal to `v1/record/` before it compares or blesses, so a bless rewrites only the version 2 part. `mixed_sample_verified_by_the_crate` checks `mixed/record/` with `verify_chain`.
*   **New tests in `chain_tests.rs`.** `lines_are_checked_under_their_own_version`: in one record, a version 1 line of each new kind and a version 1 `outcome` with each new state are refused by the reader as malformed, the same lines as version 2 pass, `v` 0 and `v` 3 are refused, and the writer refuses the same events with `StateNotAllowed` and writes nothing. `event_version_round_trips`: events of version 1 and 2 written with the writer come back from `read_chain` and the reader with their own `v`, and a version 1 line in the middle of version 2 lines keeps the chain whole. The unit tests in `event.rs` (`names_round_trip`, `allows_follows_the_table`, `control_is_a_kind_with_no_state`, `to_line_escapes_strings`) follow the new kinds, states, signature and `version`.
*   **Python verifier.** `scripts/verify_chain.py` gets `MIN_VERSION = 1`, `VERSION = 2` and `STATES` as a table per version: `STATES[1]` is today's table, `STATES[2]` adds the 4 kinds with `{None}` and the 3 outcome states. `check_line` refuses `v` outside 1 to 2, a kind not in the line's table and a state not allowed there, with the reader's texts. The output and the exit codes do not change.
*   **Shell test.** `scripts/tests/test_verify_chain.sh` runs every current case on the version 1 sample at its new path, and adds: the whole mixed sample with its anchor (exit 0, the anchor's fingerprint), a version 2 kind in a version 1 line of a copy (exit 1, `kind run does not exist in version 1`), a new outcome state in a version 1 line (exit 1), and `v` 3 (exit 1). A line it edits breaks the chain at the next line too, so each case checks the first failing line, as the current cases do.
*   **The M2 record.** `docs/runs/m2/`, a version 1 record of 112 lines, still verifies with the same fingerprint under the new `scripts/verify_chain.py`. The builder runs it as a targeted check, and the document there does not change.
*   **HS1.** No file of `crates/protocol`, `crates/helper`, `crates/xtask`, `Cargo.lock` or `rust-toolchain.toml` changes, so `helper/SHA256SUMS` does not change.
*   **AN1.** The task settles no assumption, so `docs/check-library-answers.md` does not change.
*   **DOC1.** `docs/evidence-schema.md` gives version 2 in full: `v` an integer from 1 to 2, the kinds and states per version, the new fields in `outputs` of "Record" ("New fields live in `outputs`"), the reasons with the kinds that carry them, the rule that each line is checked under its own version, a record that mixes versions, and the two samples with the bless command. `crates/evidence/README.md` says that each line is checked under its own version and names the two samples. The gateway's behavior does not change apart from the `v` of its lines, which the schema gives.

## Change targets

- [ ] [crates/evidence/src/event.rs](../../../crates/evidence/src/event.rs) (Modify): `VERSION = 2`, `MIN_VERSION = 1`, `Event.version`, the new kinds and states, `REASONS`, `Kind::exists_in`, `Kind::allows(version, state)`, `to_line` with `self.version`, and the unit tests.
- [ ] [crates/evidence/src/lib.rs](../../../crates/evidence/src/lib.rs) (Modify): the re-export of `MIN_VERSION`, `parse_line` under the line's version, `Event.version` from `v`, the `version` of `Error::StateNotAllowed` and its text.
- [ ] [crates/evidence/src/writer.rs](../../../crates/evidence/src/writer.rs) (Modify): `append` checks version, kind and state. The doc comment of `open` says it goes on from a version 1 last line. The test helper `event` sets `version`.
- [ ] [crates/evidence/tests/chain_tests.rs](../../../crates/evidence/tests/chain_tests.rs) (Modify): `version` in the event helpers, the v1 and mixed sample tests, `lines_are_checked_under_their_own_version`, `event_version_round_trips`, and a test that `docs/evidence-schema.md` names every reason of `REASONS`.
- [ ] `crates/evidence/tests/sample/v1/` (Create, by `git mv` of `tests/sample/record/` and `tests/sample/last-fingerprint`, bytes unchanged).
- [ ] `crates/evidence/tests/sample/mixed/` (Create: `record/` and `last-fingerprint`, written with `EVIDENCE_BLESS=1 cargo test -p evidence --locked --test chain_tests mixed_sample_written_by_the_crate`).
- [ ] `crates/evidence/tests/sample/record/` and `crates/evidence/tests/sample/last-fingerprint` (Delete, moved to `v1/`).
- [ ] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (Modify, the two `Event` literals in `write_corr` and in the recovery at start): `version: VERSION`. Required by the new field.
- [ ] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) and [crates/cli/tests/cli_tests.rs](../../../crates/cli/tests/cli_tests.rs) (Modify, two `Event` literals each): `version: evidence::VERSION`. Required by the new field.
- [ ] [scripts/verify_chain.py](../../../scripts/verify_chain.py) (Modify): `MIN_VERSION`, `VERSION`, `STATES` per version, `check_line` under the line's version, the docstring.
- [ ] [scripts/tests/test_verify_chain.sh](../../../scripts/tests/test_verify_chain.sh) (Modify): the version 1 sample at its new path and the mixed-sample and per-version cases.
- [ ] [docs/evidence-schema.md](../../evidence-schema.md) (Modify): version 2 in full, as DOC1 above says.
- [ ] [crates/evidence/README.md](../../../crates/evidence/README.md) (Modify): "each line is checked under its own version", the two samples, the files.
- [ ] Search with `grep -rn` for other documents and scripts that say `v` is always 1, name `tests/sample/record` or `tests/sample/last-fingerprint`, or count the sample's lines, outside `docs/designs/` and `docs/tasks/`. Change only those that the move makes wrong, and add each one to these targets first.
- [ ] Writing audit (rule 18) of `docs/evidence-schema.md` and `crates/evidence/README.md`: better-writing, no-ai-slop and humanizer, in that order, recorded under "## Writing audit".
- [ ] Targeted checks: `cargo fmt --all --check`, `cargo clippy -p evidence -p gateway -p cli --all-targets --locked -- -D warnings`, `cargo test -p evidence -p gateway -p cli --locked`, `bash scripts/tests/test_verify_chain.sh`, `python3 scripts/verify_chain.py docs/runs/m2` (prints the fingerprint of `docs/runs/m2/README.md`), `shellcheck scripts/tests/test_verify_chain.sh`, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The `integration` run of the pull request: `range/test-m1.sh` and `range/test-m2.sh` verify a record that the gateway now writes as version 2 with `scripts/verify_chain.py`, and `check-integration.sh: PASS range` ends it.

## Unverified blind-spot risks

*   None. The reader, the writer and the Python verifier are tested on the same two samples, and the integration run checks a real version 2 record.

## Pre-review exclusions

*   The design document does not change: its "the 7 of version 1" is settled by the Kinds decision above, and the fix of the design text belongs to the owner.
*   No writer of the new kinds, states, fields or reasons: CL2 to CL8 write them. This task only makes the reader, the writer and the verifier accept them and documents them.
*   No check of the contents of `outputs` in the reader or the Python verifier, as the Reasons decision says.
*   The plan block, the signatures, `plan_show` and the approvers files: CL1 tasks 2 to 7.

Spec review: required

## Handoff

*   Step done: checklist, committed on top of 1678adaced2126eb8710541ec8b8776680d27b14.
*   Next: spec review (rule 3: five production code files change, and the public API of `crates/evidence` changes).
*   Read: this checklist.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
