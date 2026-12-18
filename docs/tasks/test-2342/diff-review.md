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

## Round 2 (fix-diff)

Reviewed head: 970e4de79c142216837889885efbeb228246e573

[✅ LGTM]

Reviewed the fixes since aab0d6e33b61efa78eaf32564d03fa9609c2b366 at head 970e4de79c142216837889885efbeb228246e573: the `account_lock` case of the `reverse` pre-check and `restore_account` in helper/seawall-helper, and the matching checklist edits ("Change targets", "Test plan", "Test results", "Pre-review exclusions", "Code-review fixes", "Handoff"). Checked:

*   `reverse` pre-check (helper/seawall-helper lines 1505-1516): a missing `expire` (neither `-e` nor `-L`) is accepted. A dangling or live symlink, a non-regular file, an unreadable file or a value that is not empty or all digits still exits 2 through `fail_reverse` before any change.
*   `restore_account` (lines 1214-1218): with no `expire` file it restores the letter, checks `passwd -S` against it and leaves field 8 alone. That is the exact prior state for a state saved by the old helper, which ran only `usermod -L`. A dangling symlink falls through to `cat`, which fails and gives `x`, so `why` is set. The pre-check refuses that case first in any event.
*   The apply path cannot leave a new-helper state with no `expire` file. `save_account` writes into `$state_dir/.<plan id>.new`, and a failed write removes that directory before the rename (lines 1388-1399), so the missing-file branch is reached only by an old-helper state.
*   `shellcheck helper/seawall-helper` and `dash -n helper/seawall-helper` pass at this head.
*   The checklist now matches the code. The exclusion is gone, and the Test plan replaces "removed" with "a symlink" and adds the `p5`/`p6` cases. Test results records both containers. No local absolute path or range value appears in the changed records.

[P3] helper/install.md line 156 (the reverse cell of the `account_lock` row) says the reverse always runs `chage -E`. It does not mention that a saved state from the earlier helper has no expiry date, so the reverse leaves field 8 as it is. This matters only to an operator who upgrades with a pending plan. Fix if wanted: add one sentence to that cell, for example "A saved state from a helper before this change has no expiry date, and the reverse leaves field 8 as it is."

### Triage

1.  [P3] The reverse cell of the `account_lock` row in helper/install.md does not say what the reverse does with a saved state from the earlier helper: PROPOSE FIX, as a follow-up. The finding holds: `restore_account` in helper/seawall-helper leaves field 8 as it is when the saved state has no `expire` file, and the cell says only that `chage -E` runs. It matters only to an operator who upgrades the helper with a pending plan. The round passed, and a change outside the records folder now needs a new round (rule 5), so the fix goes to `followups.md`.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: c7e928c13839c3f5aa9e696eec175b3edc31db3b

[✅ LGTM]

Rebase round, whole task diff against the new origin/main (merge base cc5cf231, git diff of the diff file matches `git diff $(git merge-base HEAD origin/main)` byte for byte, reviewed head c7e928c). The helper changes merged cleanly with the `os_release` fact of origin/main: `shellcheck helper/seawall-helper helper/tests/refused_input.sh` and `dash -n helper/seawall-helper` pass at the head, and the runner's check.sh log ends with `check.sh: PASS c7e928c13839c3f5aa9e696eec175b3edc31db3b` (`refused_input: PASS 356 cases`). The range-diff shows only context changes from origin/main in the design and helper/install.md hunks, and every other task commit pairs as "=". `fact_account_state`, `account_expiry`, `save_account`, `perform_account`, `restore_account` and the `reverse` pre-check match the checklist, the task requirements and the design, and the docs (docs/designs/seawall.md "The helper", "Closed lists", "Check files"; helper/install.md; docs/threat-model.md; docs/m0-answers.md; docs/dependencies.md) agree with the code.

[P2] docs/tasks/test-2342/egm_lite_checklist.md, "Pre-review exclusions", third bullet: "The check file `default-account-unlocked.toml` does not exist yet (`checks-library/` is a later task)". After the rebase it is false: origin/main (cc5cf23) added checks-library/default-account-unlocked.toml, checks-library/README.md and crates/checks/tests/library_tests.rs. The file needs no change, because it keys on the fact value `unlocked`, which this change keeps. Fix: reword the bullet to say that the check file exists since cc5cf23 and needs no change, because `finding = "unlocked"` still holds. Also update the "Review baseline:" line (still d3b1699) and the "Dependency" text to the new base.

[P2] checks-library/README.md line 8 ("finds an unlocked account from the helper's account list ... the fix locks the account") and the comment on line 1 of checks-library/default-account-unlocked.toml ("A default account exists and is unlocked"): both are still true under the fact's new meaning. Still, these are the user-facing descriptions of the check whose meaning this task changes (AGENTS.md rule 18), and they do not say that a password-locked account with no expiry date is still a finding. Fix (optional): after "unlocked account", add "(not both password-locked and expired)" in the README line, and say "the fix locks the password and expires the account". If the README changes, add a "Writing audit" entry for it.

### Triage

1.  [P2] The "Pre-review exclusions" bullet on `default-account-unlocked.toml`, the "Review baseline:" line and the "Dependency" text of the checklist are stale after the rebase: PROPOSE FIX, fixed in this round in the records folder. The finding holds: origin/main cc5cf231 (TEST-2338) added `checks-library/default-account-unlocked.toml`, whose `[detect]` keys on `finding = "unlocked"`, a value this change keeps, so the file needs no change. The bullet now says so, "Review baseline:" is the new merge base cc5cf231b1984440f24c47e57599e648ff27bc04, and "Dependency" names the rebase onto it.
2.  [P2] `checks-library/README.md` and the comment on line 1 of `checks-library/default-account-unlocked.toml` do not say that a password-locked account with no expiry date is still a finding: PROPOSE FIX, as a follow-up. The finding holds, and the reviewer marks the fix optional: both texts stay true under the new meaning of `unlocked`. The round passed, and a change outside the records folder now needs a new round (rule 5), so the fix goes to `followups.md`.

Final verdict: LGTM
