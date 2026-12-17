# Follow-ups: TEST-2317

## From the code review

*   [P3] Add a `.gitattributes` entry such as `crates/evidence/tests/sample/** -text`, so that a checkout with `core.autocrlf=true` keeps the sample files byte for byte. Without it, `sample_written_by_the_crate` and `scripts/tests/test_verify_chain.sh` fail on such a checkout.

## From the diff review, round 2 (fix-diff)

*   [P3] In `docs/evidence-schema.md`, line 33, replace "Numbers are finite, also an integer too large for 64 bits" with "Numbers are finite as 64-bit floats, integers included: an integer literal too large for a 64-bit float is refused."
*   [P3] In `scripts/tests/test_verify_chain.sh`, `fresh` runs in a command substitution, so `|| exit 1` after `mktemp` exits only the subshell. After each `dir="$(fresh)"`, stop the script when `dir` is empty.
