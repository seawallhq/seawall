# Spec review: TEST-2317

## Round 1

[✅ LGTM]

[P2] Decisions, "Input" and "Output": the checklist does not say what the verifier does with a directory that has no `evidence-NNNNNN.jsonl` file (an empty export, or one that holds only other files). `verify_chain` in `crates/evidence/src/lib.rs` returns 64 zeros for it, so the crate accepts it. Fix: state that the verifier prints `verify_chain: OK <64 zeros>` and exits 0, as the crate does. Add a shell case "a directory with no record files, with an anchor" that exits 1 with `ANCHOR MISMATCH`. Say in `docs/evidence-schema.md` that only an anchor shows a record that was removed as a whole.

[P2] Decisions, "Checks for each line": Python's `json` accepts some lines that `serde_json` rejects even before the canonical check. A number such as `1e400` becomes `inf`, and `parse_constant` does not catch it because it only handles the literals `NaN`, `Infinity` and `-Infinity`. A lone surrogate escape such as `"\ud800"` is also accepted. Fix: pass a `parse_float` hook that rejects a non-finite result, and reject a string that holds a surrogate code point. Or list both under "what the verifier does not check" in `docs/evidence-schema.md`, next to the canonical encoding.

[P2] Change targets, the edit to seawall.md "3. `crates/evidence/` (M0)" (rule 18): the design line for `crates/evidence/tests/chain_tests.rs` says it holds "byte-for-byte agreement with `scripts/verify_chain.py` on a fixed sample". In the plan, the Rust test does not run Python, and the agreement comes from the Rust test and `scripts/tests/test_verify_chain.sh` together. Fix: reword that design line to say that the Rust test writes and verifies the fixed sample and that `scripts/tests/test_verify_chain.sh` runs the verifier on it.

[P2] Decisions, "The sample": the builder generates the sample "once" with the crate's `Writer`, and the checklist gives no command that does it again. If the line format changes on purpose later, nobody can rebuild the sample in the same way. Fix: have the "Sample written by the crate" test write the files into `tests/sample/record` when an environment variable is set (for example `EVIDENCE_BLESS=1`), and name that variable in `docs/evidence-schema.md` or in the test's doc comment.

[P3] Change targets, `scripts/tests/test_verify_chain.sh`, the edited-line case: "one character of a value changed in line 2" works only if the line still parses with valid types, so the case expects the failure on line 3. Fix: say the changed character is inside a string value, for example in `target` or `time`.

[P3] Change targets, `crates/evidence/tests/chain_tests.rs`, "Sample written by the crate": also assert that the temporary directory holds exactly the two files of the sample, so that an extra rotation into a third file fails the test.

[P3] Decisions, "Checks for each line": "no duplicate key (read with `object_pairs_hook`)" does not say whether a duplicate key in a nested object of `inputs` or `outputs` is rejected too. The hook runs for every object, so state that it is, and the crate rejects the same line through its canonical check.

### Triage

*   [1] [P2] PROPOSE FIX: the checklist left a directory with no record file open. `verify_chain` in `crates/evidence/src/lib.rs` starts from 64 zeros and returns them when `for_each_line` finds no file. The fix is trivial and clearly right, so it goes into the checklist instead of `followups.md`: the "Input" decision now says the verifier prints `verify_chain: OK <64 zeros>` and exits 0, the shell test gets the case "a directory with no record files, with an anchor" that exits 1 with `ANCHOR MISMATCH`, and the `docs/evidence-schema.md` target says that only an anchor shows a record removed as a whole.
*   [2] [P2] PROPOSE FIX: Python's `json` accepts `1e400` as `inf` and a lone surrogate escape, which `serde_json` rejects. The fix is trivial and clearly right, so it goes into the checklist: the "Checks for each line" decision now adds a `parse_float` hook that rejects a non-finite value and the rejection of a string with a surrogate code point, and the shell test gets a case for each.
*   [3] [P2] PROPOSE FIX: line 400 of `docs/designs/seawall.md` puts the byte-for-byte agreement in `chain_tests.rs`, which does not run Python. The fix is trivial and clearly right, so it goes into the checklist: the `seawall.md` change target now rewords that line to say that the Rust test writes and verifies the sample and `scripts/tests/test_verify_chain.sh` runs the verifier on it.
*   [4] [P2] PROPOSE FIX: the checklist gave no way to rebuild the sample. The fix is trivial and clearly right, so it goes into the checklist: with `EVIDENCE_BLESS=1`, the test "Sample written by the crate" writes the sample files instead of comparing them, its doc comment names the variable, and `docs/evidence-schema.md` says how to rebuild the sample.
*   [5] [P3] PROPOSE FIX: the edited-line case now changes one character inside the `time` string value of line 2, so the line still parses and the failure is on line 3.
*   [6] [P3] PROPOSE FIX: the test "Sample written by the crate" now also asserts that the temporary folder holds exactly the two files of the sample.
*   [7] [P3] PROPOSE FIX: the "Checks for each line" decision now says that `object_pairs_hook` runs for every object, so a duplicate key in a nested object of `inputs` or `outputs` is rejected too, as the crate rejects it through its canonical check.

Final verdict: LGTM
