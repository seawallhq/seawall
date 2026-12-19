# Follow-ups: TEST-2369

*   [P3] From diff review round 1: `scripts/verify_chain.py` and `scripts/tests/test_verify_chain.sh` lost the final line feed that both had at the baseline. Fix: restore the final line feed in both files. Fixed in the code-review fixes.
*   [P3] From diff review round 1: `crates/evidence/src/lib.rs` line 167, `crates/evidence/tests/chain_tests.rs` line 345 and `scripts/verify_chain.py` line 8 are doc comment or docstring lines of 121, 123 and 105 characters, while the text around them wraps at 100. Fix: rewrap them at 100 characters.
*   [P3] From diff review round 1: `Kind::exists_in` in `crates/evidence/src/event.rs` gives the four new kinds `version == 2`, so when a later slice raises `VERSION` to 3, `run`, `read`, `exception` and `data_import` stop existing in version 3. Fix: write `(2..=VERSION).contains(&version)` and extend `exists_in_follows_the_versions`.
