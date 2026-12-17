# Checklist: M0-E Standalone chain verifier and the evidence schema document

Macro task: 01a283af-7c0e-7f9f-a201-4e6b02c43aa8
Task id: test-2317
Branch: task/test-2317
Review baseline: bf7a6c78ee6169fb1bcf8940075f0a6e805c6f48
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 6: Verify the record without the tool", "Record", "3. `crates/evidence/` (M0)" and "Verification Plan"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), "Lessons from earlier repositories" (tests use temporary folders)

## Goal

Add `scripts/verify_chain.py`, a verifier of the record that needs only the Python standard library, and `docs/evidence-schema.md`, the document of the format. A fixed sample record under `crates/evidence/tests/` shows that the crate and the verifier agree byte for byte. A shell test runs CUJ 6.

## Checked on 2026-12-17

*   M0-D (TEST-2316) has merged to `main` (commit bf7a6c7). The `evidence` crate has `Writer::open`, `Writer::append`, `fingerprint`, `read_all` and `verify_chain`, and writes files named `evidence-NNNNNN.jsonl`.
*   `scripts/check.sh` runs every `scripts/tests/*.sh`, so a new shell test runs there with no change to `check.sh`.
*   The change adds no dependency. Rule 20 does not apply.

## Decisions the design leaves open

*   Input: the verifier takes the path of a record directory. It reads the files as the crate does: only names that match `evidence-NNNNNN.jsonl`, numbered from `evidence-000001.jsonl` with no gap, and an empty last file is accepted, while an empty file before the last one fails as malformed. A missing directory is an error. A directory with no record file is an empty chain: the verifier prints `verify_chain: OK <64 zeros>` and exits 0, as the crate's `verify_chain` returns 64 zeros for it. Only an anchor shows a record that was removed as a whole.
*   Checks for each line, the same as the crate's `verify_chain` except the rebuild: the file ends with a line feed, the bytes decode as UTF-8, the line parses as a JSON object with exactly the 13 keys in the design's order and no duplicate key (read with `object_pairs_hook`, which runs for every object, so a duplicate key in a nested object of `inputs` or `outputs` is rejected too, as the crate rejects it through its canonical check), the types of the keys as in the crate (`v` and `seq` are integers from 0 to 2^64 - 1 and never a boolean, `installation` and `time` are strings, `corr`, `component`, `target` and `action` are a string or `null`, `prev` is 64 lower-case hexadecimal characters), `v` is 1, `kind` is a known kind, the state is one that the kind allows, `seq` is the previous `seq` plus 1 from 1, and `prev` is the SHA-256 of the previous line's bytes without the line feed, across file boundaries, with 64 zeros for the first line. `NaN`, `Infinity` and `-Infinity` are rejected. A `parse_float` hook rejects a number whose value is not finite, such as `1e400`, and a string, key or value, that holds a surrogate code point, such as `"\ud800"`, is rejected, because `serde_json` rejects both.
*   The verifier does not rebuild the line with `json.dumps` and compare it, because Python and `serde_json` print some floats differently (`1e+20` against `1e20`). So it does not check whitespace between tokens or the escaping. The fingerprints cover the raw bytes, so an edit still breaks the chain. `docs/evidence-schema.md` says so.
*   Output: on success the last line of standard output is `verify_chain: OK <last fingerprint>`. On the first failure it prints `verify_chain: FAIL <file>:<line>: <reason>` and stops.
*   Anchor: `--anchor <file>` reads a file that holds the fingerprint that the operator stored. Surrounding whitespace is ignored, and anything else than 64 lower-case hexadecimal characters is an error. When the chain is whole and the last fingerprint differs, it prints `verify_chain: ANCHOR MISMATCH last <fingerprint> anchor <fingerprint>`. When they match, it prints `verify_chain: OK <fingerprint> anchor matches`. The `anchor` command of the tool is a later task. This file format is what that command must write, and the schema document says so.
*   Exit codes: 0 when the chain is whole and the anchor, when given, matches. 1 for a broken chain, a malformed line or an anchor mismatch. 2 for a usage error, a missing directory, an unreadable file or a malformed anchor file.
*   Python: standard library only (`argparse`, `hashlib`, `json`, `pathlib`, `re`, `sys`), no syntax newer than Python 3.9, so it runs with the Python 3 of Debian 13 and Ubuntu 24.04. It reads each file in binary mode, line by line, so a large record does not need to fit in memory.
*   The sample: two files, so it covers the continuation across files. It has seven lines, one of each kind, both a `null` and a string `target`, a string with a quote, a backslash, a line feed and non-ASCII characters, nested objects and arrays, an integer and a float in `inputs` or `outputs`. The crate's `Writer` generates the files, with a size limit that rotates after the fourth line, and the builder commits them. The test "Sample written by the crate" writes the files into `tests/sample/record` and `tests/sample/last-fingerprint` instead of comparing them when the environment variable `EVIDENCE_BLESS=1` is set, so the sample can be rebuilt after an intended change of the line format.

## Change targets

- [x] `scripts/verify_chain.py` (create): the verifier above, executable, with `#!/usr/bin/env python3` and a module docstring that links `docs/evidence-schema.md`. Run as `python3 scripts/verify_chain.py [--anchor <file>] <record directory>`.
- [x] `crates/evidence/tests/sample/record/evidence-000001.jsonl` and `crates/evidence/tests/sample/record/evidence-000002.jsonl` (create): the fixed sample record above.
- [x] `crates/evidence/tests/sample/last-fingerprint` (create): the last fingerprint of the sample, 64 lower-case hexadecimal characters and a line feed, in the anchor file format.
- [x] `crates/evidence/tests/chain_tests.rs` (modify): two cases. "Sample written by the crate": a `Writer` in a temporary folder appends the same seven events with the same size limit, and the temporary folder holds exactly the two files of the sample, and each written file equals the sample file byte for byte. With `EVIDENCE_BLESS=1` it writes the sample files instead, and its doc comment names the variable. "Sample verified by the crate": `verify_chain` on `tests/sample/record` returns the fingerprint in `tests/sample/last-fingerprint`. The paths come from `env!("CARGO_MANIFEST_DIR")`. The test does not run Python, so `cargo test` keeps no Python dependency.
- [x] `scripts/tests/test_verify_chain.sh` (create): CUJ 6 as a scripted test. It clears every `GIT_*` variable, works in a folder from `mktemp -d` removed by a `trap`, and copies the sample into it for each case. Cases:
    *   The sample with `--anchor crates/evidence/tests/sample/last-fingerprint`: exit 0, and the last line is `verify_chain: OK <fingerprint> anchor matches` with the same fingerprint as the file. With the crate test above, this shows the crate and the verifier agree on the sample.
    *   One character changed inside the `time` string value of line 2 of the first file, so the line still parses with valid types: exit 1, and the output names that file and line 3, the first line whose `prev` no longer matches.
    *   A line removed, and two lines swapped: exit 1.
    *   The last line of the first file edited, so the break is across the file boundary: exit 1, and the output names line 1 of the second file.
    *   A whole chain with an anchor file that holds another fingerprint: exit 1, and the output has `ANCHOR MISMATCH` with both fingerprints.
    *   A torn tail (bytes with no line feed at the end of the last file), a gap in the file numbers, an empty first file, a duplicate key, a state that the kind does not allow and a `seq` of `true`: exit 1.
    *   A number `1e400` in `inputs`, and a string that holds `\ud800`: exit 1.
    *   A directory with no record files, with `--anchor crates/evidence/tests/sample/last-fingerprint`: exit 1, and the output has `ANCHOR MISMATCH`.
    *   An empty last file: exit 0.
    *   A missing directory, and an anchor file with text that is not a fingerprint: exit 2.
- [x] `docs/evidence-schema.md` (create): the format for a reviewer who has only the record. The files and their names, the rotation, the line format with the 13 keys in order and the type of each, the kinds and their states, the fingerprint and the chain across files, the empty last file, the anchor file format, how to run `scripts/verify_chain.py` and read its output and exit codes, how to rebuild the sample with `EVIDENCE_BLESS=1`, what the verifier does not check (the canonical encoding), and what the chain cannot show (a removed last line, a removed last file or a record removed as a whole, without an anchor). It links the design section "Record" instead of copying its reasons.
- [x] [seawall.md](../../designs/seawall.md) "3. `crates/evidence/` (M0)" (modify, rule 18): add the lines for `crates/evidence/tests/sample/` and `scripts/tests/test_verify_chain.sh`. Reword the line of `crates/evidence/tests/chain_tests.rs`: the Rust test writes and verifies the fixed sample, and `scripts/tests/test_verify_chain.sh` runs `scripts/verify_chain.py` on it, so the two together show the byte-for-byte agreement. Link `docs/evidence-schema.md` from the section "Record".
- [x] Run `shellcheck` on the new test, `python3 scripts/check_docs.py`, and `cargo test -p evidence --locked`, `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p evidence --locked` runs the two sample cases with the earlier cases, and all pass.
*   `bash scripts/tests/test_verify_chain.sh` runs every case above and exits 0.
*   `shellcheck scripts/tests/test_verify_chain.sh` and `python3 scripts/check_docs.py` exit 0.
*   `gitleaks dir` in `scripts/check.sh` passes with the sample's 64-character fingerprints in it.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   The `seawall evidence anchor` command and an export command belong to the command line, a later task. This task only fixes the anchor file format that the verifier reads.
*   The design's "Journeys" item runs CUJ 6 on the range. The range does not exist yet, so this task runs CUJ 6 on the fixed sample, as the Macro task asks.
*   The crate does not change. Its `verify_chain` already checks the canonical encoding, which the Python verifier leaves out.
*   `scripts/check.sh` does not change, because it already runs every `scripts/tests/*.sh`.

Spec review: required

## Code-review fixes

- [x] Code review, finding 1 (important): `scripts/verify_chain.py` now refuses arrays and objects nested deeper than 127, the line's own object included, as `serde_json` does, with an iterative scan before `json.loads`. `verify` also catches `RecursionError` next to `ValueError`. Checked against the crate's `verify_chain`: 127 deep passes in both, 128 deep fails in both. Three cases in `scripts/tests/test_verify_chain.sh`: 127, 128 and 3001 deep.
- [x] Code review, finding 2 (nit): a `parse_int` hook refuses an integer literal whose float is not finite, as `serde_json` does. The crate's `verify_chain` also fails a line whose `inputs` is `1` and 400 zeros. One test case.
- [x] Code review, finding 3 (nit): the exit-code table of `docs/evidence-schema.md` has its own row for a usage error, with the argparse message.
- [x] Code review, finding 4 (nit): `docs/evidence-schema.md` says that `v` and `seq` are unsigned 64-bit integers, and documents the nesting limit and the integer range.
- [x] Code review, finding 5 (nit): `sample_verified_by_the_crate` returns early under `EVIDENCE_BLESS=1`.
- [x] Code review, findings 6 and 7 (nits): the `_pairs` docstring names only the duplicate key. The follow-ups that findings 1, 3 and 4 close are out of `followups.md`.
- [x] `fresh` in `scripts/tests/test_verify_chain.sh` ran in a subshell, so its counter never moved and every case reused one folder. It now takes a new folder from `mktemp -d`.

## Handoff

*   Step done: triage of diff review round 2 (fix-diff), verdict LGTM, two P3 findings in `followups.md`.
*   Head: the commit "docs: triage of TEST-2317 diff review round 2".
*   Last reviewed head: 1b8f70577eee75d7b88ebef7fac9b8d72fd4e5fb.
*   Next step: the code-review tail step.
*   Files to read: this checklist, `diff-review.md`, `code-review.md`, `followups.md`.


---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
