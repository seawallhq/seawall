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

## Round 2 (fix-diff)

Reviewed head: 8bf7da2cbdd91227f315bfc530db9eae5293bc06

[✅ LGTM]

Checked the fixes since 4333c70 at head 8bf7da2:

- Finding 1 (final line feed): `scripts/verify_chain.py` and `scripts/tests/test_verify_chain.sh` now end with a line feed (`tail -c 1` prints 0a for both). Only the last line changed. `bash scripts/tests/test_verify_chain.sh` passes.
- Finding 2 (reason test scope): `the_schema_names_every_reason` in `crates/evidence/tests/chain_tests.rs` (lines 813-831) now cuts the page from `## Reasons, version 2` to the next `\n## ` heading. The slice arithmetic is right: `section[1..].find(...)` gives an offset into `section[1..]`, and `&section[..end + 1]` ends at that heading's line feed. `### ` subheadings do not end the cut. The test fails with a clear message when the heading is missing. The test passes at this head. A mutation check confirms the scope: with only the `stopped` row removed from the table (`stopped` still appears in "Fields in outputs, version 2"), the test fails with "\"Reasons, version 2\" of docs/evidence-schema.md does not name stopped". The page's claim that a test checks the table now holds. `cargo fmt --check -p evidence` is clean.
- Finding 3 stays a follow-up in `docs/tasks/test-2369/followups.md`, and the code does not change for it. The records (`code-review.md`, `followups.md`, the checklist "## Code-review fixes" and "## Handoff") match the code changes.

### Triage

The round has no findings. Findings 1 and 2 of the code review are fixed at 8bf7da2, and finding 3 stays in followups.md.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 0a68eaa8c24d747495e6b84e7ea777f59ce8b716

[✅ LGTM]

(rebase) round, reviewed head 0a68eaa8c24d747495e6b84e7ea777f59ce8b716.

Clean claim checked:
- I ran git range-diff --creation-factor=100 1678adaced2126eb8710541ec8b8776680d27b14..01f14f34a71228ab9d4e6002dd024beca96bfd91 a9d859c96eddd04fb8d27c5463454f27d903bce1..0a68eaa8c24d747495e6b84e7ea777f59ce8b716 in the worktree. Its output matches the range-diff file; the only difference is the trailing newline.
- All 10 task commits pair as "=". There is no unpaired commit (< or >) and no changed added, removed or file header line.
- The new head equals the reviewed head 0a68eaa (the worktree HEAD). The new base a9d859c is origin/main and the merge-base of the head.
- The last reviewed head 8bf7da2 is an ancestor of the old head 01f14f3. git diff --name-only 8bf7da2 01f14f3 lists only docs/tasks/test-2369/code-review.md, docs/tasks/test-2369/diff-review.md and docs/tasks/test-2369/egm_lite_checklist.md, all in the records folder. The old head holds no unreviewed code.

Note: the new base (a9d859c, "M3 close: documentation drift (TEST-2368)") also touches docs/agents.md, which the task changes too. The two changes sit in different hunks: lines 257-260 on main, and lines 525-616 in the task. The task commits still pair as "=", so nothing needs a review. The base's edit to docs/designs/check_library.md changes the HelperSums return type and the binary.rs root rule. Neither touches the CL1 record version 2 interfaces.

No findings.

### Triage

None: the reviewer reported no findings.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: b879a309ae3e32579a3d3e561472837c4b33d79c

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 11 task commits with no changed added or removed line and no changed file header line.

*   Old base: a9d859c96eddd04fb8d27c5463454f27d903bce1
*   Old head: 2aea2d8f997904de7e631d63d0a1833769589343
*   New base: dd9b94eaf77a551a778c748516b92848cc721516
*   New head: b879a309ae3e32579a3d3e561472837c4b33d79c
*   Last reviewed head: 0a68eaa8c24d747495e6b84e7ea777f59ce8b716
*   Range-diff file: rebase-clean-test-2369-round-4.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  67b6710 =  1:  6d639bd TEST-2369 checklist: record version 2
     2:  85c030e =  2:  bd02214 docs: triage spec review round 1 of TEST-2369
     3:  105e08e =  3:  c42e5ee docs: triage spec review round 2 of TEST-2369
     4:  5234204 =  4:  d14cd78 feat: record version 2 (TEST-2369)
     5:  54e369c =  5:  2746ac1 docs: fix the writing audit record of TEST-2369
     6:  e06c374 =  6:  42e7c77 docs: triage diff review round 1 of TEST-2369
     7:  d73f682 =  7:  a901e2c docs: record the code review of TEST-2369
     8:  552b382 =  8:  2abfb42 fix: code-review fixes of TEST-2369
     9:  5344e6a =  9:  376618d docs: triage diff review round 2 of TEST-2369
    10:  0a68eaa = 10:  7f690f9 docs: record no blocking issues for TEST-2369
    11:  2aea2d8 = 11:  b879a30 docs: triage diff review round 3 (rebase) of TEST-2369
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
