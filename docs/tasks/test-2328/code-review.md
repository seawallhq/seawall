# Code review of TEST-2328

Note: the `code-review` skill (`code-review medium 9`) ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #9 and its head by the agent that runs the code review. The instructions forbid subagents for the finder angles, so all four angles ran in that one agent. The output held no local absolute paths, so no path was replaced and no backticks were added.

Reviewed head: 15710c1a0ae072719f7efea1c185f181302a3df3

```json
[
  {
    "file": "docs/tasks/test-2328/egm_lite_checklist.md",
    "line": 133,
    "summary": "The privacy check calls the run logs clean, but it left out one run that goes public with the switch. Run 50056743178 of the still-open pull request 8 ran on the `seawall` runner set and was still running at the time of the scan, and pull request 8 stays open, so a later push or force-push to it is not scanned either. Fix: scan that run log and the pull request 8 head and force-push `before` commits again just before the switch, and add that rescan as an owner step under \"After the merge\".",
    "failure_scenario": "The owner makes the repository public after this pull request merges. The log of run 50056743178, and any pull request 8 commit or force-push `before` sha from after the scan, are published without a scan for host names, addresses or secrets.",
    "severity": "important",
    "category": "security"
  },
  {
    "file": "docs/tasks/test-2328/egm_lite_checklist.md",
    "line": 137,
    "summary": "A local commit that names a home-network address and the range's SSH user has no guard against a push. Commit 845530f is on the local branch `task/test-2320` only, and test-2320 is a pending task whose builder will push that branch. The record files it only as \"an item for the owner\". Fix: add an owner step under \"After the merge\" to rewrite or scrub 845530f on `task/test-2320` before that branch is ever pushed, and escalate it to the owner before the switch.",
    "failure_scenario": "The coordinator starts TEST-2320 after the repository is public. The builder pushes `task/test-2320` with commit 845530f, and the owner's home-network address and SSH user become public.",
    "severity": "important",
    "category": "security"
  },
  {
    "file": "docs/tasks/test-2328/egm_lite_checklist.md",
    "line": 87,
    "summary": "The \"After the merge\" list contradicts itself. Its first bullet tells the owner to turn on the merge queue with the `ci` check `check` required, and its third bullet says a follow-up task must adapt `scripts/merge.sh` and rule 8 before the queue is required on `main`. Fix: say that the merge queue is turned on only after the `scripts/merge.sh` follow-up merges, and move that step after the follow-up.",
    "failure_scenario": "The owner works through the list in order and turns on the merge queue at once. The next `scripts/merge.sh` run calls `gh pr merge --squash --match-head-commit`, which only queues the pull request, so the merged-tree check runs against a `main` that has not changed yet and the gate misreports.",
    "severity": "important"
  },
  {
    "file": "docs/tasks/test-2328/egm_lite_checklist.md",
    "line": 59,
    "summary": "The empirical-test change target, which the acceptance criterion and the Known risks item depend on, is still unchecked and unrecorded at the head, although the `ci` run of this pull request exists and passed. Run 50058382769 passed on the image `ubuntu-26.04`, release `ubuntu26/20261129.15`, and its log ends with `check.sh: PASS`. Fix: record the run id, its duration and the image name and version in the checklist and check the item, before the merge.",
    "failure_scenario": "AGENTS.md rule 14: \"The diff reviewer still checks each known risk against the code and raises it at its real severity.\" The Known risks item says the reviewer checks that the recorded run ran on `ubuntu-26.04`, but no run is recorded, so the pull request merges with that check never written down.",
    "severity": "nit",
    "category": "review-md"
  },
  {
    "file": "AGENTS.md",
    "line": 60,
    "summary": "AGENTS.md says in the present tense that the `integration` workflow runs the range tests on a GitHub-hosted Linux runner, right after it says that the repository has no `integration` workflow yet. Fix: write \"When it exists, the `integration` workflow runs them on a GitHub-hosted Linux runner, as ...\".",
    "failure_scenario": "A reader or agent takes the sentence at face value and expects range tests to run in CI today. No workflow runs them.",
    "severity": "nit"
  },
  {
    "file": "SECURITY.md",
    "line": 9,
    "summary": "The new interim path names no channel: \"Until the repository is public, a person with access tells the owner directly.\" The line also goes stale on the day the repository is public. Fix: name the channel, such as a private message to the owner on GitHub, or drop the line once private vulnerability reporting is on.",
    "failure_scenario": "A collaborator finds a flaw before the switch and has no documented private way to reach the owner. After the switch, a reader sees an instruction that no longer applies.",
    "severity": "nit",
    "category": "security"
  },
  {
    "file": "docs/tasks/test-2328/egm_lite_checklist.md",
    "line": 101,
    "summary": "The privacy record counts the pull requests in two ways. It says the fetch got \"the heads of pull requests 1 to 7\", then queries the timelines of \"each of the 8 pull requests\", and it never says how pull request 8's head was covered. Fix: say that pull request 8's head is the branch `task/test-2319`, which the `refs/heads/*` fetch covered, or fetch `refs/pull/8/head` and correct the count.",
    "failure_scenario": "A later reader cannot tell from the record whether pull request 8's head commits were among the 111 scanned commits, in a record that is meant to show that the whole public history was scanned.",
    "severity": "nit",
    "category": "security"
  }
]
```

## Triage

### Finding 1: egm_lite_checklist.md:133, run 50056743178 and later pull request 8 pushes not scanned (important): fix

Decision: fix, in the records only.

Evidence: the record says "Run 50056743178 of pull request 8 was still running and was not scanned". `gh run view 50056743178` now shows the run completed (conclusion `failure`), on head d04d0ef of `task/test-2319`, which is pull request 8 and still open. The record has no step that scans it, or any later pull request 8 push, before the switch. The fix scans the run log now, records the result in "Privacy check", and adds an owner step under "After the merge": rerun the run-log, pull request and force-push searches just before the switch to public.

### Finding 2: egm_lite_checklist.md:137, commit 845530f on task/test-2320 has no guard (important): fix

Decision: fix, in the records only.

Evidence: `git branch -a --contains 845530f` lists only the local `task/test-2320`, and `git ls-remote origin` has no `task/test-2320`, so the record is right that the switch alone does not expose it. But test-2320 is a pending task, and its builder pushes its branch. The fix adds an owner step under "After the merge": the owner removes the address and the SSH user from 845530f on `task/test-2320` before that branch is pushed, and the coordinator escalates the item to the owner before the switch. The record keeps naming only the commit and file, never the value.

### Finding 3: egm_lite_checklist.md:87, "After the merge" turns on the merge queue before the merge.sh follow-up (important): fix

Decision: fix, in the records only.

Evidence: the first bullet of "After the merge" turns on the merge queue with the `ci` check `check` required, and the third bullet says the follow-up that adapts `scripts/merge.sh` and rule 8 must come before the queue is required. The fix reorders the list: make the repository public and turn on private vulnerability reporting now, and turn on the merge queue only after the `scripts/merge.sh` follow-up merges. The `merge_group` trigger in `ci.yml` stays, because it does nothing until the queue is on.

### Finding 4: egm_lite_checklist.md:59, the empirical ci run is not recorded (nit): fix

Decision: fix. The finding is a nit, and the fix is trivial and in the records only, so it is marked to fix and not in `followups.md`.

Evidence: `gh pr checks 9` shows `check pass 1m40s`, run 50058382769. Its "Set up job" section shows `Image: ubuntu-26.04` and the image release `ubuntu26/20261129.15`, and the log ends with `check.sh: PASS d04ea1b02d61bfa51efdd0da6e9f8d721b3d0e76`, the merge commit `refs/pull/9/merge`. The fix records the run id, the duration and the image name and version in the empirical-test change target and checks it. That also settles the Known risks item and the two `[⏳ ACK]` items on the runner image and the organization's Actions minutes.

### Finding 5: AGENTS.md:60, present tense for the integration workflow (nit): fix

Decision: fix. The finding is a nit, and the fix is a one-line wording change that is clearly right, so it is marked to fix. Diff review round 1 raised the same point as a [P3], and the fix removes that entry from `followups.md`. The change is outside the records folder, so it gets the fix-diff round of rule 16.

Evidence: AGENTS.md line 60 says "This repository has no `integration` workflow yet" and then "The `integration` workflow runs them on a GitHub-hosted Linux runner too". The fix writes "When it exists, the `integration` workflow runs them on a GitHub-hosted Linux runner, as "Test range" in the design says."

### Finding 6: SECURITY.md:9, the interim path names no channel (nit): follow-up

Decision: follow-up. The fix needs the owner to choose a channel, or waits for the switch to public, so it is not trivial. `followups.md` already holds it as a [P2] from diff review round 1, so no new entry is added.

### Finding 7: egm_lite_checklist.md:101, the pull request count in the privacy record (nit): fix

Decision: fix. The finding is a nit, and the fix is trivial and in the records only, so it is marked to fix and not in `followups.md`.

Evidence: `git ls-remote origin` shows `refs/pull/8/head` at d04d0ef, the same commit as `refs/heads/task/test-2319`, and `gh pr list` shows that pull request 8 has the head branch `task/test-2319`. So the `refs/heads/*` fetch covered pull request 8's head, and only the wording is wrong. The fix says so in the "Refs and commits" list.

Blocking issues: none
