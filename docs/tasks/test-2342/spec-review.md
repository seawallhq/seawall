# Spec review: TEST-2342

## Round 1

[✅ LGTM]

[P2] Change targets, `fact_account_state` ("as `pam_unix` counts it", "`0` count as not expired"): `pam_unix` (check_shadow_expiry) treats every `sp_expire` other than -1 as a date, so a field 8 of `0` is expired for sshd with `UsePAM yes`. The plan reports `L` with `0` as `unlocked`. That errs on the safe side: it raises a finding for an account that is already blocked. But the sentence "as `pam_unix` counts it" is then not true. Fix: keep the rule, and write that `0` is read as "never" on purpose, even though `pam_unix` refuses it. Say this in the helper comment and in the `account_state` text of helper/install.md. Or count `0` as expired, like `pam_unix` does. Either way, the "Test plan" case "`L` with field 8 `0` gives `unlocked`" must match the choice.

[P2] Change targets, `account_expiry`: "empty or all digits" puts no bound on the length. A field such as `99999999999999999999` passes the check, but `[ "$f" -ge "$today" ]` in dash then fails with "Illegal number". Inside an `if`, that reads as "not expired", so the fact guesses a value instead of exiting 1. Fix: also refuse a field of more than 9 digits (a date in the year 4707) with "cannot read the expiry date", and add that case to the fact tests in "Test plan".

[P2] Test plan, "Failures": "a wrapper at `/usr/sbin/usermod` that runs `usermod -L` only". The restore of a failed apply also calls `usermod -U` for a prior `P`. A wrapper that always runs `-L` would make that restore fail, and `apply` would exit 2, not 1. Fix: the wrapper drops only the `-e 1` words and passes every other argument to the real `usermod`. Then `apply` exits 1, and `passwd -S` and field 8 are as before.

[P2] Test plan, "Range": the acceptance criterion says the reverse restores the prior state exactly, but the range steps only compare `chage -l` and `account_state`. `unlocked` does not tell `P` from `NP`. Fix: read `passwd -S guest` before the apply and after the reverse, and record that the letter is the same.

[P3] Change targets, `account_expiry`: an account that is in `/etc/passwd` but has no `/etc/shadow` line makes `getent shadow` exit 2. `account_state` then exits 1, where it printed a value before. This is rare on Debian and Ubuntu. Fix: name the case in the helper comment, or treat exit 2 as an empty field 8 (not expired).

### Triage

1.  [P2] `0` and "as `pam_unix` counts it": PROPOSE FIX, applied to the checklist. The rule stays: `0` is read as "never" on purpose, so the fact errs toward a finding. The checklist now says so in place of "as `pam_unix` counts it", and asks for the same sentence in the helper comment and in the `account_state` text of helper/install.md. The test case "`L` with field 8 `0` gives `unlocked`" matches this choice.
2.  [P2] No length bound on field 8: PROPOSE FIX, applied to the checklist. `account_expiry` also refuses a field of more than 9 digits with "cannot read the expiry date", and the fact tests in "Test plan" get that case.
3.  [P2] The `usermod` wrapper of the failure test: PROPOSE FIX, applied to the checklist. The wrapper drops only the words `-e 1` and passes every other argument to the real `usermod`, so `apply` exits 1, and `passwd -S` and field 8 are as before.
4.  [P2] The range steps do not compare the letter: PROPOSE FIX, applied to the checklist. The range steps read `passwd -S guest` before the apply and after the reverse and record that the letter is the same.
5.  [P3] No `/etc/shadow` line: PROPOSE FIX, applied to the checklist. The case is named in the helper comment: `getent shadow` exits 2, and `account_state`, `save_account` and the checks exit 1 with "cannot read the expiry date". Reading it as "not expired" would let `save_account` save a value it never read.

All five fixes are trivial and change the checklist only, so `followups.md` gets none of them.

Final verdict: LGTM
