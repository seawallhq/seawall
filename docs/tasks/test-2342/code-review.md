# Code review: TEST-2342

## Round 1

Pull request: #27
Reviewed head: 24f44e6d6586a2ccfcf4f34c9776008d73ab46a9
Level: medium

```json
[
  {
    "file": "helper/seawall-helper",
    "line": 1499,
    "summary": "A plan saved by the old helper can no longer be reversed, so the account stays locked. The new `reverse` pre-check calls `fail_reverse` when `$saved/expire` is missing, and every `account_lock` state saved by the old helper lacks that file, including one whose guard timer is still pending when the helper is upgraded. Fix: treat a missing `expire` file as 'expiry not changed' and skip the `chage` restore. The old apply never touched field 8, so skipping it restores the prior state exactly.",
    "failure_scenario": "The old helper runs `apply account_lock guest p1 600`. The operator installs the new helper before the timer fires. The timer's `reverse p1` (or a manual `reverse p1`) exits 2 with 'the saved expiry date of p1 is not valid', keeps the state and writes `reverse-failed`. `guest` stays password-locked and the tool cannot undo it; only a hand edit of the state directory can.",
    "severity": "important"
  }
]
```

### Triage

*   [1] [important] FIX: confirmed. In helper/seawall-helper, the `account_lock` case of the `reverse` pre-check (lines 1498-1501) calls `fail_reverse` when `$saved/expire` is missing, and `save_account` (line 1163) is the only writer of that file, so every `account_lock` state saved by the helper before this change has none. `restore_account` (line 1212) also reads a missing file as `x`. The checklist lists this case under "Pre-review exclusions" ("A helper upgrade with a pending `account_lock` plan is out of scope"), but that exclusion has no `Accepted by:` line, and the gap leaves an account locked with no way back through the helper. The fix is small and keeps the restore exact, because the old apply never changed field 8. Fix: in the `reverse` pre-check and in `restore_account`, read a missing `expire` file (not a symlink) as "expiry not changed" and skip the `chage -E` restore and its read-back check. Keep the refusal for an `expire` file that exists and is not empty or all digits. Remove the exclusion from the checklist, change the matching `reverse` sentence in "Change targets" and the "Failures" case of a removed `expire` file in "Test plan", and add a case where a saved state with no `expire` file is reversed: the letter is restored and field 8 is as before.

Blocking issues: none
