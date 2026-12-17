# Follow-ups: TEST-2317

## From diff review round 1

*   [P2] Make `scripts/verify_chain.py` fail cleanly on deeply nested JSON. A line whose `inputs` nests 3000 arrays makes `_has_surrogate` raise `RecursionError`, which prints a traceback instead of a `verify_chain: FAIL <file>:<line>:` line. The crate's `serde_json` rejects nesting deeper than 128. In `check_line`, reject a value nested deeper than 128 with a `ValueError`, catch `RecursionError` next to `ValueError` in `process` and report it as malformed, and add a case to `scripts/tests/test_verify_chain.sh`.
*   [P3] In `docs/evidence-schema.md`, replace "The integers are unsigned 64-bit values" with "`v` and `seq` are unsigned 64-bit integers." Integers inside `inputs` and `outputs` can be negative.
*   [P3] In the exit-code table of `docs/evidence-schema.md`, say that a usage error prints the argparse usage message (`usage: verify_chain ...` and `verify_chain: error: ...`) and exits 2, instead of `verify_chain: ERROR <what>`.

## From the code review

*   [P3] Add a `.gitattributes` entry such as `crates/evidence/tests/sample/** -text`, so that a checkout with `core.autocrlf=true` keeps the sample files byte for byte. Without it, `sample_written_by_the_crate` and `scripts/tests/test_verify_chain.sh` fail on such a checkout.
