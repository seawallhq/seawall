# Diff review: TEST-2342

## Round 1

Reviewed head: aab0d6e33b61efa78eaf32564d03fa9609c2b366

[✅ LGTM]

Reviewed head aab0d6e33b61efa78eaf32564d03fa9609c2b366 against the merge base d3b169910cef88c4b49f026eec983b5ec978a9aa. Checked: `fact_account_state`, `account_expiry`, `save_account`, `perform_account`, `restore_account` and the `reverse` pre-check in helper/seawall-helper, the apply failure path (restore of a step that did not take effect), and the doc edits in docs/designs/seawall.md ("The helper", "Closed lists", "Check files"), helper/install.md, docs/threat-model.md, docs/m0-answers.md and docs/dependencies.md. `shellcheck`, `dash -n`, `scripts/check_docs.py` and `cargo test -p checks --locked` (including the design-names format test) pass at this head. No stale "locks the password only" or `UsePAM yes` key-login limit text is left outside the task records. The writing audit has an entry for each changed user-facing document and each of the three skills. No dependency version is added or updated.

[P2] The task body asks for "helper tests" that show a key login and a password login fail after apply, and that both work again after reverse with the prior expiry date. These ran by hand in the containers and on the range, and the checklist records them under "Test results", but no committed test covers the new fact logic (`L` plus the field 8 comparison, `0`, empty, future and past dates, the 9-digit limit). Fix: when the `integration` workflow lands, add these container cases to it. Or now, add a small `helper/tests/` case that runs `fact_account_state` with stubbed `passwd`, `getent` and `date` on `PATH`, so the expiry arithmetic runs in `scripts/check.sh`. (helper/seawall-helper lines 431-464, 1052-1068.)

[P3] `reverse` and `restore_account` accept a saved `expire` file with trailing blank lines (`cat` strips them), so "one line" is not enforced exactly. This is harmless because the value is still empty or all digits. Fix if wanted: compare the file's line count, or leave the comment as "empty or all digits". (helper/seawall-helper lines 1498-1505.)

### Triage

1.  [P2] No committed test of the new fact logic: PROPOSE FIX, as a follow-up. The finding holds: the key-login, password-login, reverse and fact cases ran by hand in the containers and on the range and are recorded under "Test results" in the checklist, while `scripts/check.sh` runs only `helper/tests/refused_input.sh` for the helper. The round passed, and a change outside the records folder now needs a new round (rule 5), so the fix goes to `followups.md`: a `helper/tests/` case that runs `fact_account_state` with stubbed `passwd`, `getent` and `date` on `PATH`, or the container cases in the `integration` workflow when it lands.
2.  [P3] The saved `expire` file is not checked to be one line: PROPOSE FIX, as a follow-up. The finding holds: `$(cat ...)` strips trailing newlines, so a file with trailing blank lines passes the `*[!0-9]*` test (helper/seawall-helper, the `account_lock` case of the `reverse` pre-check). The value is still empty or all digits, so the restore is correct. The fix goes to `followups.md`.

Final verdict: LGTM
