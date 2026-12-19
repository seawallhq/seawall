# Diff review: TEST-2369

## Round 1

Reviewed head: 4333c70a9744f3ed30e69eaa6c2a82b3105bdea6

[✅ LGTM]

Checked: the reader, writer and Python verifier against the checklist decisions and "Record" (VERSION 2, MIN_VERSION 1, Event.version, exists_in, allows(version, state), REASONS with 35 unique entries covering the design list and the signature reasons, VersionLowered across files in walk_chain, verify() and the writer, including after a reopen). The reader and the Python verifier give the same error texts. The v1 sample under crates/evidence/tests/sample/v1/ is byte-identical to the base sample (sha256 of both record files and last-fingerprint compared with 1678ada). The mixed sample keeps the v1 sample as a byte prefix, and the bless path writes only mixed/. The gate lines in crates/gateway/src/main.rs (gate_fields, HelperDecision with SumMatch) match "Record" and CL0 "Interfaces", and docs/evidence-schema.md "Gate lines" and docs/agents.md (lines 528 and 616) match the code. Nothing under range/ or crates/cli/src reads `v` or `outputs.expected`. `python3 scripts/verify_chain.py docs/runs/m2` still prints the fingerprint in docs/runs/m2/README.md, and `bash scripts/tests/test_verify_chain.sh` passes. The writing audit covers all three changed documents and all three skills. HS1, AN1 and DOC1 hold.

[P3] scripts/verify_chain.py (last line, 328) and scripts/tests/test_verify_chain.sh (last line, 266): the change removes the trailing newline that both files had at the baseline ("\ No newline at end of file" in the diff). Fix: restore the final line feed in both files.

[P3] crates/evidence/src/lib.rs:167, crates/evidence/tests/chain_tests.rs:345 and scripts/verify_chain.py:8: the edited doc comments and docstring have lines of 121, 123 and 105 characters, while the surrounding text wraps at 100. Fix: rewrap these lines at 100 characters.

[P3] crates/evidence/src/event.rs `Kind::exists_in`: the four new kinds use `version == 2` while the old kinds use `(MIN_VERSION..=VERSION)`. When a later slice raises VERSION to 3, `run`, `read`, `exception` and `data_import` will stop existing in version 3 unless someone edits this match. The unit test `exists_in_follows_the_versions` pins only versions 0 to 3. Fix (optional): write `(2..=VERSION).contains(&version)`, or add a comment that says a new version must extend this match.

### Triage

1.  [P3] `scripts/verify_chain.py` and `scripts/tests/test_verify_chain.sh` lost their final line feed. PROPOSE FIX. Verified: `tail -c 1` of both files is not a line feed, and the base of `scripts/verify_chain.py` at 5e34c3a ends with one. Written to followups.md: the round passed, so no change goes after the reviewed head.
2.  [P3] Doc comment and docstring lines wider than 100 characters. PROPOSE FIX. Verified: `crates/evidence/src/lib.rs` line 167 has 121 characters, `crates/evidence/tests/chain_tests.rs` line 345 has 123 and `scripts/verify_chain.py` line 8 has 105. Written to followups.md.
3.  [P3] `Kind::exists_in` writes `version == 2` for the four new kinds. PROPOSE FIX. Verified: `crates/evidence/src/event.rs` line 145. Version 3 does not exist yet, so nothing fails today, but a later raise of `VERSION` would drop the kinds. The fix is `(2..=VERSION).contains(&version)`, with the unit test `exists_in_follows_the_versions` updated to match. Written to followups.md.

Final verdict: LGTM
