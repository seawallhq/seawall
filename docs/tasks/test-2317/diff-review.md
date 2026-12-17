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
