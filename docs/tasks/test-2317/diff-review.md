# Diff review: TEST-2317

## Round 1

Reviewed head: 012da8c9886bd40792b3ab176539a20ee74887cc

[✅ LGTM]

Checked: the diff of scripts/verify_chain.py, scripts/tests/test_verify_chain.sh, crates/evidence/tests/chain_tests.rs, the sample under crates/evidence/tests/sample/, docs/evidence-schema.md and docs/designs/seawall.md, against the checklist, the design sections "CUJ 6", "Record", "3. `crates/evidence/` (M0)" and "Verification Plan", and the crate's verify_chain in crates/evidence/src/lib.rs. At the reviewed head, `bash scripts/tests/test_verify_chain.sh` passes, `cargo test -p evidence --locked` passes (20 tests), and `shellcheck` and `python3 scripts/check_docs.py` exit 0. The Python checks match the crate's parse_line and verify_chain (file naming, gap, empty file before the last, line feed, UTF-8, keys, types, v, kind and state, seq, prev), apart from the canonical rebuild, which the checklist and the schema document leave out on purpose. Every acceptance criterion is met: the crate and the verifier agree on the fixed sample, an edited line and an anchor mismatch are rejected, and CUJ 6 runs as a scripted test.

[P2] scripts/verify_chain.py:117-123 and 147-154: deeply nested JSON crashes the verifier with a traceback, and it does not print a FAIL line. I appended a correctly chained line whose `inputs` is 3000 nested arrays to a copy of the sample. `_has_surrogate` raised `RecursionError: maximum recursion depth exceeded`, and the output had no `verify_chain: FAIL <file>:<line>:` line. On older Pythons, `json.loads` itself can raise the same error. The two verifiers also disagree on depth: serde_json rejects nesting deeper than 128 (its default recursion limit), so the crate's verify_chain fails such a line, while the Python verifier accepts depths up to about 1000. Fix: in check_line, reject a value nested deeper than 128 with a ValueError, so the result matches the crate. Also catch RecursionError next to ValueError at line 202 and report it as Malformed. Add a case to the shell test.

[P3] docs/evidence-schema.md:33: "The integers are unsigned 64-bit values" reads as a rule for every integer in the line. Integers inside `inputs` and `outputs` can be negative. Fix: "`v` and `seq` are unsigned 64-bit integers."

[P3] docs/evidence-schema.md:73: the exit-2 row says the output is `verify_chain: ERROR <what>` for a usage error too. On a usage error, argparse prints `usage: ...` and `verify_chain: error: ...` instead. Fix: say that a usage error prints the argparse usage message.

### Triage

*   [1] [P2] PROPOSE FIX: confirmed. `_has_surrogate` in `scripts/verify_chain.py` recurses once for each nesting level, and `process` catches only `ValueError` around `check_line`, so a `RecursionError` escapes as a traceback. The crate's `serde_json` stops at depth 128. The round passed, so the fix goes to `followups.md`: reject nesting deeper than 128 in `check_line`, report a `RecursionError` as a malformed line, and add a case to `scripts/tests/test_verify_chain.sh`.
*   [2] [P3] PROPOSE FIX: confirmed. Line 33 of `docs/evidence-schema.md` reads as a rule for every integer, while `inputs` and `outputs` can hold negative integers. The fix goes to `followups.md`.
*   [3] [P3] PROPOSE FIX: confirmed. `python3 -I scripts/verify_chain.py --bogus` prints `usage: verify_chain ...` and `verify_chain: error: ...` and exits 2, not `verify_chain: ERROR <what>`. The fix goes to `followups.md`.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 1b8f70577eee75d7b88ebef7fac9b8d72fd4e5fb

[✅ LGTM]

Scope: the fixes between 012da8c9886bd40792b3ab176539a20ee74887cc and 1b8f70577eee75d7b88ebef7fac9b8d72fd4e5fb (code-review findings 1 to 7 and the `fresh` fix). `bash scripts/tests/test_verify_chain.sh` passes at this head. `python3 scripts/verify_chain.py --bogus x` prints the argparse usage line and `verify_chain: error: unrecognized arguments: --bogus` and exits 2, as the new row of the exit table says. `MAX_DEPTH = 127` matches serde_json's recursion limit of 128 for `Value`, which `crates/evidence/src/lib.rs` parses into. The string-aware scan in `_check_depth` runs before `json.loads`, so `json.loads` and `_has_surrogate` never recurse more than 127 deep. `_int` calls `float()` before `int()`, so a very long literal is refused as out of range and never reaches Python's int-digit limit.

- [P3] docs/evidence-schema.md:33: "Numbers are finite, also an integer too large for 64 bits" is unclear. A reader can take "64 bits" to mean the u64 range, but an integer above 2^64 - 1 in `inputs` or `outputs` is accepted (serde_json reads it as an f64). Only a literal whose 64-bit float value is infinite is refused. Fix: "Numbers are finite as 64-bit floats, integers included: an integer literal too large for a 64-bit float is refused."
- [P3] scripts/tests/test_verify_chain.sh:31-33: `fresh` runs in a command substitution, so `|| exit 1` exits only that subshell. If `mktemp` fails, `dir` is empty and the case fails later with a misleading message rather than stopping the script. This is harmless in practice. Fix (optional): after each `dir="$(fresh)"`, check that `dir` is not empty, or let `fresh` print nothing and have the caller test it.

### Triage

*   [1] [P3] PROPOSE FIX: confirmed. Line 33 of `docs/evidence-schema.md` says "Numbers are finite, also an integer too large for 64 bits", which a reader can take as the u64 range, while the rule is that a number's 64-bit float value is finite. The round passed, so the fix goes to `followups.md`.
*   [2] [P3] PROPOSE FIX: confirmed. In `scripts/tests/test_verify_chain.sh`, `fresh` runs in a command substitution, so its `|| exit 1` after `mktemp` leaves only that subshell and the caller goes on with an empty `dir`. The fix goes to `followups.md`.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: e5e879e8466d65748b9678bb566b581b0eb0c502

[✅ LGTM]

(rebase) round after a clean rebase, reviewed head e5e879e8466d65748b9678bb566b581b0eb0c502.

Clean-claim check:
- Re-running `git range-diff --creation-factor=100 bf7a6c7..89767a1 082b878..e5e879e` in the worktree gives the same output as the range-diff file (identical apart from the trailing newline).
- All 9 task commits are paired and all 9 pairs are "=". No line has < or >, and no added or removed line or file header changed.
- The new head e5e879e equals the reviewed head and HEAD of the worktree. The new base 082b878 is origin/main and the merge base of the new head.
- The last reviewed head 1b8f705 is an ancestor of the old head 89767a1. `git diff --name-only 1b8f705 89767a1` lists only files in the records folder docs/tasks/test-2317/ (code-review.md, diff-review.md, egm_lite_checklist.md, followups.md). The old head holds no unreviewed code.

The range-diff shows no change to review. No findings.

### Triage

None: the reviewer raised no findings.

Final verdict: LGTM
