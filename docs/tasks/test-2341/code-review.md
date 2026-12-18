# Code review: TEST-2341, pull request #31

Head reviewed: `8c30c101ccf7e54894c002ba91e83bab8b750256`. Level: medium (`code-review medium 31`).

## Reviewer output

The second look found nothing to add.

```json
[
  {
    "file": "scripts/check-integration.sh",
    "line": 42,
    "summary": "The integration gate can call a heavy change light and skip the range test. `changed_files` runs `git diff --name-only`, which detects renames by default and lists only the new path, so a file moved into `docs/` or renamed to `*.md` hides the deleted source path. Fix: use `git diff --no-renames --name-only` (or `--name-status --no-renames`), and add a rename case to scripts/tests/test_check_integration.sh.",
    "failure_scenario": "A PR runs `git mv range/test-m1.sh docs/test-m1.sh` (or renames `helper/seawall-helper` to `helper/seawall-helper.md`). Step 1 lists only `docs/test-m1.sh` and prints `check-integration.sh: PASS light`. The range never runs, and scripts/merge.sh accepts a change that removes or breaks the range test.",
    "severity": "important"
  },
  {
    "file": "scripts/check-integration.sh",
    "line": 84,
    "summary": "A failed `up.sh` makes the EXIT trap stop and delete a range that was already running. When `<dir>/run` exists from another run, `up.sh` refuses at once (\"run range/down.sh first\"). `finish` then runs `range/down.sh` anyway, and down.sh kills that run's machines and deletes its `run/`. Line 107 has already removed that run's logs. Fix: install the trap, and remove the logs, only after `up.sh` has made its own `run/`. For example, refuse up front when `$dir/run` exists, and skip down.sh when `failed=up` (up.sh already runs down.sh on its own failures).",
    "failure_scenario": "On the owner's range host, SEAWALL_RANGE_DIR points at a folder with a live range (a manual `up.sh`, or another task's test). Someone runs `scripts/check-integration.sh <base>` for a heavy change. up.sh exits 1 because run/ exists, and finish() runs down.sh, which TERMs or KILLs the other run's qemu processes and deletes their run folder and keys. The output says only `FAIL up`.",
    "severity": "important"
  }
]
```

## Triage

### 1. `scripts/check-integration.sh` line 42: renames hide the source path (important): fix

Confirmed. `git diff` is a porcelain command, and since git 2.9 it detects renames unless told otherwise (`diff.renames` is unset in this repository, so the default applies). With rename detection on, `--name-only` prints only the new path. A `git mv range/test-m1.sh docs/test-m1.sh` then lists only `docs/test-m1.sh`. That path matches `docs/*` on line 51, so the script prints `PASS light` and skips the range. Fix: `git diff --no-renames --name-only "$merge_base" HEAD` on line 42, plus a rename case in `scripts/tests/test_check_integration.sh`. The file is a gate file (AGENTS.md rule 8), so the fix needs the owner's approval like the rest of the change.

### 2. `scripts/check-integration.sh` line 84: a failed `up.sh` stops another live range (important): fix

Confirmed. `range/up.sh` dies at its first checks when `$dir/run` exists ("exists from an earlier run, live or not: run range/down.sh first"), before it creates anything. `check-integration.sh` then sets `failed=up` and exits. The EXIT trap `finish` runs `range/down.sh` without conditions, and down.sh stops every machine listed in the pid files of `$dir/run` and deletes that folder. Line 107 has already removed `$dir/logs` before `up.sh` ran. A live range in the same `SEAWALL_RANGE_DIR` (a manual `up.sh`, or another task's test on the range host) is therefore stopped, and its run files and logs are lost. On a fresh CI runner `run/` never exists, so the risk is on the range host. Fix: before the trap and the `rm -rf`, fail with `FAIL setup` when `$dir/run` exists, and skip `down.sh` in `finish` when `failed=up`, because up.sh already runs down.sh on its own failures after it created `run/`.

Findings marked to fix: 2. Contested: 0.

Blocking issues: none
