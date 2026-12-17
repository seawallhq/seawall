# Checklist: M0-O Prepare the repository to go public under seawallhq

Macro task: 01a28402-65ca-7037-a04d-51e555a264c4
Task id: test-2328
Branch: task/test-2328
Review baseline: 0aa5c3d676f45a8c0ce1ecee5dfbaf929d5736e6
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Test range", "Target Files to Create/Modify" > "1. Repository root (M0)", "Verification Plan"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the `ci.yml` paragraph and "The integration check"), rule 3 (Records), rule 8 (Merging: the gate files), rule 10 (No AI attribution), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 19 (Security fixes), rule 20 (Newest versions)

## Goal

The repository moved from `filipeaaoliveira/seawall` to `seawallhq/seawall` on 2026-12-17. The owner makes it public once this task merges, with GitHub's merge queue and GitHub-hosted runners. This task updates the repository path, the security and contribution contacts, and the CI runner, says in the design where range tests run in CI, and records a privacy check of the whole history.

## Checked on 2026-12-17

*   M0-C (TEST-2315, the CI workflow) has merged to `main` (commit 0aa5c3d). The review baseline is `origin/main`.
*   `git grep -n filipeaaoliveira/seawall` outside `docs/tasks/` finds one line: `.claude/task-config.json` `github_repository`. Inside `docs/tasks/`, only the record of the merged task `test-2314` names it, and records of merged tasks stay as they are.
*   The other mentions of `filipeaaoliveira` are the commit identity `144428646+filipeaaoliveira@users.noreply.github.com` in `.claude/task-config.json` and AGENTS.md rule 11. That is the owner's GitHub no-reply address, not the repository path, and it stays.
*   The homelab runner is named in `.github/workflows/ci.yml` (the top comment, the fork-guard comment and `runs-on: seawall`), in AGENTS.md "Build and test" (the `ci.yml` paragraph) and in [seawall.md](../../designs/seawall.md) "1. Repository root (M0)" (the `ci.yml` line). No other tracked file outside the records names it.
*   The follow-ups of TEST-2314 ([followups.md](../test-2314/followups.md)) name three contact gaps: the order of the two paths in `SECURITY.md`, the fallback that only collaborators can use while the repository is private, and the issue in `CONTRIBUTING.md` that an outside contributor cannot open while it is private.

## Change targets

- [ ] [.claude/task-config.json](../../../.claude/task-config.json) (modify): `github_repository` becomes `seawallhq/seawall`. `commit_email` stays.
- [ ] [.github/workflows/ci.yml](../../../.github/workflows/ci.yml) (modify):
    *   `runs-on: ubuntu-24.04` instead of the self-hosted label `seawall`. A public repository never runs on the owner's self-hosted runners, because there a pull request from a fork runs its code on the owner's network.
    *   The trigger also has `merge_group:`, because the owner turns on the merge queue with this check required, and a required check that does not run on `merge_group` keeps a queued pull request waiting.
    *   The fork guard `if: github.event.pull_request.head.repo.full_name == github.repository` goes. On a GitHub-hosted runner, fork code runs in a GitHub virtual machine with a read-only token and no secrets (`permissions: contents: read`, `persist-credentials: false`). With the guard, the job is skipped on `merge_group`, where `github.event.pull_request` is empty, and a skipped required check counts as passed.
    *   The concurrency group becomes `ci-${{ github.event.pull_request.number || github.ref }}`, so that the runs of different merge groups do not share one group and cancel each other.
    *   The top comment says that the job runs on a GitHub-hosted runner, and why not on a self-hosted one. The comment of the apt step says that the step installs nothing when the image has the packages. The pinned tools and the result check stay unchanged.
- [ ] [AGENTS.md](../../../AGENTS.md) "Build and test" (modify, rule 18): the `ci.yml` paragraph says that the job runs on the GitHub-hosted runner `ubuntu-24.04` for pull requests and the merge queue, that fork pull requests run too, and that the repository never uses self-hosted runners because there fork code runs on the owner's network. "The integration check" says that the `integration` workflow runs the range tests on a GitHub-hosted Linux runner too.
- [ ] [seawall.md](../../designs/seawall.md) (modify, rule 18):
    *   "1. Repository root (M0)": the `ci.yml` line says that it runs `scripts/check.sh` on pull requests and the merge queue on a GitHub-hosted runner.
    *   "Test range": range tests run in CI on GitHub-hosted Linux runners, which expose `/dev/kvm`. The SSH range on the owner's first node is for local and builder runs only, and CI never reaches it. The section names no host name and no address of the node.
    *   "Verification Plan": the "Range tests" line says where they run, as "Test range" does.
- [ ] [SECURITY.md](../../../SECURITY.md) "Report a flaw privately" (modify, follow-ups of TEST-2314): GitHub private vulnerability reporting is the path: the "Report a vulnerability" button on the Security tab of `seawallhq/seawall`. Until the repository is public, a person with access tells the owner directly. The public-issue fallback goes, as does any wording that says the button is not available yet.
- [ ] [CONTRIBUTING.md](../../../CONTRIBUTING.md) "Process" (modify, follow-up of TEST-2314): an outside proposal is an issue on `seawallhq/seawall`, which anyone can open once the repository is public.
- [ ] Privacy check of the whole history (records only, in the section "Privacy check" below). The commands, with `<pattern>` placeholders spelled out in the record:

    ```text example
    gitleaks git --log-opts="--all" --redact --no-banner .
    git log --all --format='%an <%ae>%n%cn <%ce>' | sort -u
    git log --all -p --text | grep -nE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' | grep -vE 'users\.noreply\.github\.com|@example\.(com|org|net)'
    git log --all -p --text | grep -nE '(^|[^A-Za-z0-9._~-])/(Users|home|private|tmp|root|var/folders)/|[A-Za-z]:\\Users\\'
    git log --all -p --text | grep -nE '\b(10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+)\b|\.(local|lan|home\.arpa|internal)\b'
    git log --all -p --text | grep -nE 'ghp_|gho_|ghs_|github_pat_|xox[abp]-|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY'
    ```

    Each search also runs over the commit messages (`git log --all --format=%B`). Each hit is judged as a documented placeholder, a test fixture or example, or a finding. The record gives the counts and, per hit, the commit and file, never the leaked value itself. A finding goes to the owner, not into a history rewrite, and the builder escalates it.
- [ ] Run the targeted checks: `scripts/check_docs.py`, a YAML parse of `ci.yml`, `jq . .claude/task-config.json`, and `git grep -n filipeaaoliveira/seawall -- . ':!docs/tasks'`, which prints nothing.
- [ ] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.
- [ ] Empirical test: after the push, the `ci` run of the pull request on `ubuntu-24.04` passes. Wait for it with `gh run watch <run id> --exit-status`. Record its run id and duration here.

## Test plan

*   `git grep -n filipeaaoliveira/seawall -- . ':!docs/tasks'` prints nothing.
*   `grep -n 'runs-on' .github/workflows/ci.yml` shows only `ubuntu-24.04`, and `git grep -n -i -e homelab -e 'runs-on: seawall' -- . ':!docs/tasks'` prints nothing.
*   `ci.yml` parses as YAML, every `uses:` still names a 40-character commit sha, and `grep -c 'curl '` still equals `grep -c 'sha256sum -c'`.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.
*   The `ci` run of the pull request passes on a GitHub-hosted runner, and its log shows `check.sh: PASS <sha>`.
*   The section "Privacy check" holds every command above with its result.

## Blind-spot risks

*   [⏳ ACK] GitHub-hosted runners start jobs for `seawallhq/seawall` while it is still private. The M0-C record says that they did not start jobs for the old personal account. It is not known whether the organization has Actions minutes for a private repository. Scheduled test: the empirical-test change target. When the job stays queued or fails to start for billing, the builder escalates, because the acceptance criterion needs a passing run.
*   [⚠️ UNVERIFIED] GitHub-hosted Linux runners expose `/dev/kvm` to the job, which the design will state. Verification path: in the exec step, the builder cites GitHub's documentation or changelog for hardware acceleration on the standard Linux runners, and records the source here. The first range test task proves it with a run. This task adds no range test.
*   [⏳ ACK] The `ubuntu-24.04` image runs the pinned installs unchanged: `actions/setup-python` has a Linux build of Python 3.15.3 for Ubuntu 24.04, as the M0-C record says, and the image's own older shellcheck, jq and Node.js come after the pinned ones on `PATH`, because the install steps add theirs through `GITHUB_PATH`. Scheduled test: the empirical-test change target, whose log shows each pinned version.
*   [⏳ ACK] Private vulnerability reporting is turned on for the repository. It is a repository setting outside this tree. The owner turns it on with the switch to public, next to the merge queue, as "After the merge" says.

## Pre-review exclusions

*   The records of merged tasks keep `filipeaaoliveira/seawall` and the homelab runner: they record what happened.
*   No history rewrite: a privacy finding goes to the owner.
*   Making the repository public, turning on the merge queue and private vulnerability reporting, and removing the `seawall` runner set from the homelab repository are for the coordinator and the owner after the merge.
*   No `integration` workflow and no range test: they belong to a later task ("The integration check"). No gate file changes, so the checklist has no `## Gate changes` section.
*   No version change: the pinned actions and tools of `ci.yml` stay as M0-C set them on the same day (rule 20 covers only pins that a change adds or updates).

## After the merge (coordinator and owner)

*   Make the repository public, turn on private vulnerability reporting, and turn on the merge queue with the `ci` check `check` required.
*   Remove the `seawall` runner set from the homelab repository.

## Privacy check

Not run yet. The exec step fills it in.

Spec review: required

## Handoff

*   Step done: checklist.
*   Head: the commit "docs: checklist of TEST-2328".
*   Next step: spec review round 1.
*   Files to read: this checklist.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
