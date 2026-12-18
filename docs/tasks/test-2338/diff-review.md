# Diff review: TEST-2338

## Round 1

Reviewed head: ce96045660c3449a3f5a7f41ef3b510d896ea91d

[✅ LGTM]

Reviewed head: ce96045660c3449a3f5a7f41ef3b510d896ea91d (diff against merge base 1292d78d67a52db15a92acfd8b92fb9ec8c8e63b).

Checked: the four check files against the "Check files" table (finding, class, fix, health) and against range/README.md "What is planted where" and range/machines.toml (guest, 8080, libde265-0 with the Debian 13 and Ubuntu 24.04 fixed versions); the os_release fact in helper/seawall-helper (inspect-only, no-argument refusal with exit 64, exit 1 with one stderr line, key matched whole, POSIX awk); Fact::OsRelease, the per-distribution detect.below, CheckFailed reasons and the new CheckFile::state order in crates/checks/src/lib.rs; the gateway FACTS; docs updates (design "Closed lists", "Check files", plan sections 2 and 4, helper/install.md, helper/README.md, crates/checks/README.md, llms.txt) and the writing audit record. Re-ran locally: cargo fmt --check, clippy -D warnings, cargo test -p checks -p gateway, shellcheck on the three shell files, bash helper/tests/refused_input.sh (PASS 337), bash scripts/tests/test_helper_os_release.sh (PASS 10) and scripts/check_docs.py (0 problems): all pass. scripts/check.sh discovers scripts/tests/*.sh by its loop, so the new test runs there with no check.sh change.

[P3] checks-library/README.md lines 15-16: "checks it against the design and the range". The test reads range/README.md and range/machines.toml, but it holds the design's table values as literals in crates/checks/tests/library_tests.rs (four_files_one_per_row); it does not read docs/designs/seawall.md. Fix: say "checks it against its row of the design's Check files table and against what the range plants", or leave as is.

[P3] helper/seawall-helper fact_os_release: after the awk program has checked each part against ^[a-z0-9._-]+$, the shell re-checks the same form with a for loop and a second equality test. It is harmless defence, but the second test ([ "$release" = "$release_id $release_version" ]) adds nothing that the case loop does not already catch for a single-space value. Fix: keep one of the two re-checks, or leave as is.

### Triage

*   [1] [P3] PROPOSE FIX, as a follow-up. Evidence: checks-library/README.md says the test checks each file "against the design and the range", and crates/checks/tests/library_tests.rs holds the design's table values as literals (its header names "Check files" of docs/designs/seawall.md as their source) and does not read the design file. The round passed, so the wording change goes to followups.md.
*   [2] [P3] CONTEST. Evidence: in fact_os_release of helper/seawall-helper, when awk prints one token with no space, such as `debian`, `release_id` and `release_version` both become `debian` (the prefix `debian ` does not match, so `${release#"$release_id" }` leaves the value whole). Both parts pass the case loop, and only `[ "$release" = "$release_id $release_version" ]` refuses the output. The second test is not redundant, so both re-checks stay.

Final verdict: LGTM
