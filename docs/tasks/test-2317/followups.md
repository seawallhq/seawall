# Follow-ups: TEST-2317

## From the code review

*   [P3] Add a `.gitattributes` entry such as `crates/evidence/tests/sample/** -text`, so that a checkout with `core.autocrlf=true` keeps the sample files byte for byte. Without it, `sample_written_by_the_crate` and `scripts/tests/test_verify_chain.sh` fail on such a checkout.
