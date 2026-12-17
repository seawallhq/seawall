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
