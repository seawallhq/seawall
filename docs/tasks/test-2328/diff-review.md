# Diff review: TEST-2328

## Round 1

Reviewed head: d1bf8906874fbf156ec199374dd737906038cef9

[✅ LGTM]

Reviewed head d1bf8906874fbf156ec199374dd737906038cef9 against the merge base 0aa5c3d676f45a8c0ce1ecee5dfbaf929d5736e6. Checked: `git grep -n filipeaaoliveira/seawall -- . ':!docs/tasks'` prints nothing; `runs-on` in `.github/workflows/ci.yml` is only `ubuntu-26.04`, and no tracked file outside the records names the homelab runner; `ubuntu-26.04` is the newest LTS image of actions/runner-images today, and `ubuntu-latest` points to it (rule 20); the `merge_group` trigger and the concurrency group `ci-${{ github.event.pull_request.number || github.ref }}` give each merge group its own group (its ref is the unique `gh-readonly-queue/...` branch) and leave pull request runs as before; dropping the fork guard is correct on a GitHub-hosted runner, with `permissions: contents: read` and `persist-credentials: false` kept; no pinned action or tool changed; `scripts/check_docs.py` passes (49 files, 0 problems). AGENTS.md "Build and test", the design ("Test range", "1. Repository root (M0)", "Verification Plan"), SECURITY.md and CONTRIBUTING.md agree with `ci.yml` and the checklist.

Still open in the checklist, and needed before the merge but not a diff finding: the full `scripts/check.sh` on a clean tree, and the empirical `ci` run of the pull request on `ubuntu-26.04` (acceptance criterion "CI runs on a GitHub-hosted runner and passes"; Known risks item from spec round 2). The branch is not pushed yet, so no run exists to check. The record of that run must name the `ubuntu-26.04` image from the "Set up job" section.

[P2] docs/designs/seawall.md lines 262-264 ("Test range"): the new paragraph names "the owner's first node" and "The SSH range on the first node", but no part of the design introduces either term, so a reader of the public design cannot tell what the SSH range is or how a local or builder run reaches it. Fix: add one clause that defines it without a host name or address, for example "the SSH range, range virtual machines on a node of the owner's that a local or builder run reaches over SSH".

[P2] SECURITY.md line 9: the interim path "Until the repository is public, a person with access tells the owner directly" names no channel, and while the repository is private the Security tab link in line 7 is unreachable for anyone outside it. That is acceptable for the short window before the switch, but the line goes stale the moment the repository is public. Fix: either drop the line in the follow-up after the switch, or name the channel (for example a private message to the owner on GitHub). Note in followups.md that the line can go once the repository is public and private vulnerability reporting is on.

[P3] AGENTS.md line 60: "The `integration` workflow runs them on a GitHub-hosted Linux runner too" states a workflow that does not exist in the present tense, right after "This repository has no `integration` workflow yet". Fix: "When it exists, the `integration` workflow runs them on a GitHub-hosted Linux runner, as ..." or "will run".

### Triage

*   [P2] Design "Test range", the undefined "first node" and "SSH range": PROPOSE FIX in a follow-up, not in this round, because a change outside the records folder after the reviewed head needs a new diff round (rule 5). Recorded in `followups.md`.
*   [P2] SECURITY.md line 9, the interim contact path: PROPOSE FIX in a follow-up after the repository is public and private vulnerability reporting is on: drop the line, or name the channel. Recorded in `followups.md`.
*   [P3] AGENTS.md line 60, the present tense for a workflow that does not exist yet: PROPOSE FIX in a follow-up ("When it exists, the `integration` workflow runs them ..."). Recorded in `followups.md`.
*   The open items that the reviewer names (the full `scripts/check.sh` on a clean tree, and the `ci` run on `ubuntu-26.04` after the push) are later steps of this task and are not findings.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 89417865695c2cb159a9e8c22d2071048bcd25c4

[✅ LGTM]

Fix-diff round (rule 16) of `git diff d1bf8906874fbf156ec199374dd737906038cef9` at the reviewed head 89417865695c2cb159a9e8c22d2071048bcd25c4. The only change outside the records folder is the one-line wording fix in AGENTS.md "The integration check", which now reads "When it exists, the `integration` workflow runs them on a GitHub-hosted Linux runner". It no longer contradicts the sentence before it. Checked: `gh run view 50058382769` shows event `pull_request`, head 15710c1a0ae072719f7efea1c185f181302a3df3, conclusion `success`, as the empirical-test record says, and `.github/workflows/ci.yml` has not changed since that head. `gh run view 50056743178` shows head d04d0ef and conclusion `failure`, as the privacy record says. The reordered "After the merge" list now turns on the merge queue only after the `scripts/merge.sh` follow-up merges. The guard step for commit 845530f and the rescan before the switch name only the commit, the file and the branch, never a value. The record of the Known risks item names the `ubuntu-26.04` image and its version.

[P3] docs/tasks/test-2328/egm_lite_checklist.md line 76: the `[⏳ ACK]` item says the owner turns on private vulnerability reporting "with the switch to public, next to the merge queue". The reordered "After the merge" list now turns on the merge queue later, after the `scripts/merge.sh` follow-up. Fix: drop "next to the merge queue".

[P3] docs/tasks/test-2328/egm_lite_checklist.md, the first item of "Blind-spot risks": the item is now `[✅ VERIFIED]` but still says "It is not known whether the organization has Actions minutes for a private repository" and "When the job stays queued or fails to start for billing, the builder escalates". Fix: drop those two sentences or put them in the past tense, because run 50058382769 settled them.

### Triage

*   [P3] Checklist line 76, "next to the merge queue" in the `[⏳ ACK]` item: PROPOSE FIX, fixed in this round in the checklist (records folder): the words are dropped.
*   [P3] Checklist, first item of "Blind-spot risks", the open billing question: PROPOSE FIX, fixed in this round in the checklist (records folder): the two sentences are replaced by one in the past tense that cites run 50058382769.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: d777c77b2fabcdaa38fab28fadc840a2a0702b39

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 9 task commits with no changed added or removed line and no changed file header line.

*   Old base: 0aa5c3d676f45a8c0ce1ecee5dfbaf929d5736e6
*   Old head: 42cd03d51bda47542e282c3eae98a58384fe4e7e
*   New base: 57453ffde55a14b40d209bc40a1757cf644b3992
*   New head: d777c77b2fabcdaa38fab28fadc840a2a0702b39
*   Last reviewed head: 89417865695c2cb159a9e8c22d2071048bcd25c4
*   Range-diff file: rebase-clean-test-2328-round-3.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  ba23785 =  1:  c0713a5 docs: checklist of TEST-2328
     2:  81de7fa =  2:  77c40c7 docs: triage of spec review round 1 of TEST-2328
     3:  d2cb69d =  3:  e38addb docs: triage of spec review round 2 of TEST-2328
     4:  d1bf890 =  4:  81e1ab9 feat: move CI to a GitHub-hosted runner and prepare TEST-2328 to go public
     5:  15710c1 =  5:  4690cce docs: triage of diff review round 1 of TEST-2328
     6:  5bdb133 =  6:  1a846ef docs: code review of TEST-2328
     7:  8941786 =  7:  4e035d2 fix: code-review fixes of TEST-2328
     8:  239d663 =  8:  85eccf4 docs: triage of diff review round 2 (fix-diff) of TEST-2328
     9:  42cd03d =  9:  d777c77 docs: code-review tail of TEST-2328
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
