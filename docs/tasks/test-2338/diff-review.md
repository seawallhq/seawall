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

## Round 2 (fix-diff)

Reviewed head: 5c6c6c311eb9d2918b6df97cd0b09e086da47f68

[✅ LGTM]

Reviewed head: 5c6c6c311eb9d2918b6df97cd0b09e086da47f68 (fixes since ce96045660c3449a3f5a7f41ef3b510d896ea91d only).

Checked:
- docs/designs/seawall.md line 204: the three new reasons match crates/checks/src/lib.rs. `CheckFailed::as_str` returns `read_failed`, `unexpected_value` and `argument_not_in_file`. `CheckFile::state` (around lines 792-814) returns ReadFailed for a failed read, ArgumentNotInFile for an argument the file does not list, and UnexpectedValue for a value the fact cannot print, as the text says.
- docs/designs/seawall.md line 248: the `check_failed` bullet of `scope_check` now names the five reasons a check file's state adds and points to "Check files". This settles code-review finding 1. Every listed reason exists in the crate.
- scripts/tests/test_helper_os_release.sh: the new `grep -qxF` after the sed matches the line the sed writes, and uses a fixed-string, whole-line match. With the default TMPDIR the script passes 10 cases. With a TMPDIR that holds `&`, the guard fails with the new message and does not fail later in the `reads` cases. shellcheck is clean.
- Records: the checklist "## Code-review fixes" and "## Handoff" match the diff, and followups.md holds the two deferred P3 items (diff round 1 finding 1, code-review finding 2) with a fix each. The only document the fixes change is the design, which is outside rule 18's writing audit, so no audit entry is owed.

[P3] crates/checks/README.md line 15 names only `no_distribution` and `unknown_distribution`. The design now lists all five check-file reasons. Fix (optional): add one sentence that lists `read_failed`, `unexpected_value` and `argument_not_in_file` too, or leave as is, since the README describes only the package-specific rules there.

### Triage

*   [1] [P3] PROPOSE FIX, as a follow-up. Evidence: crates/checks/README.md, "Package checks", names only `no_distribution` and `unknown_distribution`, the two reasons that a `package_version` file adds. The design's "Check files" now lists five reasons, and `CheckFailed::as_str` in crates/checks/src/lib.rs also returns `read_failed`, `unexpected_value` and `argument_not_in_file`. The round passed, so the added sentence goes to followups.md.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 570b7b02c2c007ed172b784dbdab72432b79c3c3

[✅ LGTM]

Rebase round on the new origin/main d3b169910cef88c4b49f026eec983b5ec978a9aa (TEST-2335, "helper apply follow-ups of M0-G"), whole task diff at head 570b7b02c2c007ed172b784dbdab72432b79c3c3. The diff file equals `git diff $(git merge-base HEAD origin/main) HEAD`.

What this round checked:

*   The overlap with TEST-2335 in `helper/seawall-helper`, `helper/tests/refused_input.sh`, `helper/install.md` and `docs/designs/seawall.md` merges without loss. `fact_os_release` and the `(os_release)` arm sit beside the new `timer_run`, `fail_reverse` and plan-id rules of main, and touch none of them. The task stays inspect-only: no change to `apply`, `confirm`, `reverse` or `read_fact`. The refused-input additions sit next to main's new plan-id cases, and both sets run.
*   The "Closed lists" Facts bullet, the "Check files" bullets and table row, the `scope_check` reasons and the "2." and "4." plan entries of `docs/designs/seawall.md` match the code after the rebase. `helper/install.md` holds the `os_release` row next to main's edits.
*   `checks-library/*.toml` match their rows of "Check files" and what `range/README.md` and `range/machines.toml` plant (`guest`, `8080`, `libde265-0` with `debian 13` = `1.1.3-0+deb13u1` and `ubuntu 24.04` = `1.0.15-1ubuntu0.2`).
*   `CheckFile::state` gives `check_failed` with `no_distribution` or `unknown_distribution`, never `clean`, for a missing, failed, malformed or unlisted distribution (`crates/checks/src/lib.rs`, the `Finding::Below` arm of `state`).
*   Run at the reviewed head: `scripts/check.sh` ends with `check.sh: PASS 570b7b02c2c007ed172b784dbdab72432b79c3c3`, and `cargo test -p checks -p gateway --locked`, `bash helper/tests/refused_input.sh` (356 cases), `bash scripts/tests/test_helper_os_release.sh` (10 cases) and `shellcheck` on the three scripts all pass.
*   The writing audit holds an entry for each changed user-facing document and each of the three skills. No dependency is added or updated.

[P2] crates/checks/src/lib.rs, `valid_plan_id` (its doc comment says `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`): since the rebase, main's helper accepts only plan ids that start with a letter or `_` (`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, TEST-2335). `crates/checks` still accepts a leading digit, so a check file with `detect.fact = "pending"` and `finding = "9abc"` loads, but the helper can never print that value. The drift comes from main, and this task's diff does not touch the function. Fix: in a follow-up, align `valid_plan_id` in `crates/checks` (and any copy in `crates/gateway`) with the helper's form, and add a format test that refuses a `pending` finding with a leading digit. Record it in followups.md.

### Triage

*   [1] [P2] PROPOSE FIX, as a follow-up. Evidence: helper/seawall-helper on main (TEST-2335) documents and checks plan ids as `^[A-Za-z_][A-Za-z0-9_-]{0,63}$` (the `[A-Za-z_]*)` case of its plan-id check), while `valid_plan_id` in crates/checks/src/lib.rs still documents `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`. This task's diff does not touch that function, and the round passed, so the alignment and its format test go to followups.md.

Final verdict: LGTM
