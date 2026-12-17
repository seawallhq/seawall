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
*   The Macro task names `ubuntu-24.04` for the runner. This change uses `ubuntu-26.04` instead, because rule 20 asks for the newest LTS image on the day of the change, and on 2026-12-17 that is `ubuntu-26.04` (spec review round 1).
*   The follow-ups of TEST-2314 ([followups.md](../test-2314/followups.md)) name three contact gaps: the order of the two paths in `SECURITY.md`, the fallback that only collaborators can use while the repository is private, and the issue in `CONTRIBUTING.md` that an outside contributor cannot open while it is private.

## Change targets

- [x] [.claude/task-config.json](../../../.claude/task-config.json) (modify): `github_repository` becomes `seawallhq/seawall`. `commit_email` stays.
- [x] [.github/workflows/ci.yml](../../../.github/workflows/ci.yml) (modify):
    *   `runs-on: ubuntu-26.04` instead of the self-hosted label `seawall`. A public repository never runs on the owner's self-hosted runners, because there a pull request from a fork runs its code on the owner's network. The runner label names a virtual machine image that this change adds, so rule 20 applies: `ubuntu-26.04` is the newest LTS image of the [runner-images](https://github.com/actions/runner-images) list on 2026-12-17, and `ubuntu-latest` points to it.
    *   The trigger also has `merge_group:`, because the owner turns on the merge queue with this check required, and a required check that does not run on `merge_group` keeps a queued pull request waiting.
    *   The fork guard `if: github.event.pull_request.head.repo.full_name == github.repository` goes. On a GitHub-hosted runner, fork code runs in a GitHub virtual machine with a read-only token and no secrets (`permissions: contents: read`, `persist-credentials: false`). With the guard, the job is skipped on `merge_group`, where `github.event.pull_request` is empty, and a skipped required check counts as passed.
    *   The concurrency group becomes `ci-${{ github.event.pull_request.number || github.ref }}`, so that the runs of different merge groups do not share one group and cancel each other.
    *   The top comment says that the job runs on a GitHub-hosted runner, and why not on a self-hosted one. The comment of the apt step says that the step installs nothing when the image has the packages. The sentence that the runner image has none of the tools that `scripts/check.sh` needs goes: the job installs each tool at a pinned version so that CI uses the same versions as a laptop, whatever the image ships. The pinned tools and the result check stay unchanged.
- [x] [AGENTS.md](../../../AGENTS.md) "Build and test" (modify, rule 18): the `ci.yml` paragraph says that the job runs on the GitHub-hosted runner `ubuntu-26.04` for pull requests and the merge queue, that fork pull requests run too, and that the repository never uses self-hosted runners because there fork code runs on the owner's network. Its sentence that the runner image has none of the tools becomes: the job installs each tool at a pinned version so that CI uses the same versions as a laptop, whatever the image ships. "The integration check" says that the `integration` workflow runs the range tests on a GitHub-hosted Linux runner too.
- [x] [seawall.md](../../designs/seawall.md) (modify, rule 18):
    *   "1. Repository root (M0)": the whole `ci.yml` line is rewritten: it runs `scripts/check.sh` on pull requests and the merge queue on a GitHub-hosted runner, and its second sentence, on where range tests run, points to "Test range" instead of the author's machine.
    *   "Test range": range tests run in CI on GitHub-hosted Linux runners, which expose `/dev/kvm`. The job user can open it only after a udev rule grants access, which the range-test task adds. The SSH range on the owner's first node is for local and builder runs only, and CI never reaches it. The section names no host name and no address of the node.
    *   "Verification Plan": the "Range tests" line says where they run, as "Test range" does.
- [x] [SECURITY.md](../../../SECURITY.md) "Report a flaw privately" (modify, follow-ups of TEST-2314): GitHub private vulnerability reporting is the path: the "Report a vulnerability" button on the Security tab of `seawallhq/seawall`. Until the repository is public, a person with access tells the owner directly. The public-issue fallback goes, as does any wording that says the button is not available yet.
- [x] [CONTRIBUTING.md](../../../CONTRIBUTING.md) "Process" (modify, follow-up of TEST-2314): an outside proposal is an issue on `seawallhq/seawall`, which anyone can open once the repository is public.
- [x] Privacy check of the whole history (records only, in the section "Privacy check" below). The commands, with `<pattern>` placeholders spelled out in the record:

    ```text example
    gitleaks git --log-opts="--all" --redact --no-banner .
    git log --all --format='%an <%ae>%n%cn <%ce>' | sort -u
    git log --all -p --text | grep -nE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' | grep -vE 'users\.noreply\.github\.com|@example\.(com|org|net)'
    git log --all -p --text | grep -nE '(^|[^A-Za-z0-9._~-])/(Users|home|private|tmp|root|var/folders)/|[A-Za-z]:\\Users\\'
    git log --all -p --text | grep -nE '\b(10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+)\b|\.(local|lan|home\.arpa|internal)\b'
    git log --all -p --text | grep -nE 'ghp_|gho_|ghs_|github_pat_|xox[abp]-|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY'
    ```

    Before the scan, the builder fetches every ref that the public repository serves: `git fetch origin '+refs/heads/*:refs/remotes/origin/*' '+refs/pull/*/head:refs/remotes/origin/pr/*'`. It also fetches, by sha, the `before` commit of every `head_ref_force_pushed` event in `gh api repos/seawallhq/seawall/issues/<n>/timeline` of each pull request, and passes those shas to `gitleaks git` and the `git log -p` searches next to `--all`. The record gives the number of refs and commits scanned.

    The address search also matches the CGNAT and Tailscale range `100.64.0.0/10` (`100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+`) and IPv6 ULA addresses (`\b[fF][dD][0-9a-fA-F]{2}:[0-9a-fA-F:]+`). A second search looks for the owner's real host names and domains, as fixed strings (`grep -nFi -f <list>`). The builder builds the list from the inventory and configuration of the local clone of the homelab repository and keeps it in a file outside the repository. The record names the list only as `<owner host names>`, with its count, never the names. When the builder cannot build the list, the record says the search is incomplete and the builder escalates the gap to the owner.

    The same searches run over what the switch to public also exposes: the titles and bodies of every pull request (`gh pr list --state all --json number,title,body`), their review and issue comments (`gh api repos/seawallhq/seawall/pulls/<n>/comments` and `.../issues/<n>/comments`), and the runner name in the "Set up job" section of the existing `ci` run logs. A finding there also goes to the owner, who decides whether to delete those runs.

    Each search also runs over the commit messages (`git log --all --format=%B`). Each hit is judged as a documented placeholder, a test fixture or example, or a finding. The record gives the counts and, per hit, the commit and file, never the leaked value itself. A finding goes to the owner, not into a history rewrite, and the builder escalates it.
- [x] Run the targeted checks: `scripts/check_docs.py`, a YAML parse of `ci.yml`, `jq . .claude/task-config.json`, and `git grep -n filipeaaoliveira/seawall -- . ':!docs/tasks'`, which prints nothing.
- [ ] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.
- [x] Empirical test: after the push, the `ci` run of the pull request on `ubuntu-26.04` passes. Wait for it with `gh run watch <run id> --exit-status`. Record its run id, its duration, and the image name and version from the "Set up job" section of the run log here.
    Result: run 50058382769 (event `pull_request`, head 15710c1) passed in 1m40s. Its "Set up job" section shows `Image: ubuntu-26.04`, image version 20261129.15.1 and image release `ubuntu26/20261129.15`. Its log ends with `check.sh: PASS d04ea1b02d61bfa51efdd0da6e9f8d721b3d0e76`, the merge commit `refs/pull/9/merge`. The job started and ran, so the organization has Actions minutes for the private repository.

## Test plan

*   `git grep -n filipeaaoliveira/seawall -- . ':!docs/tasks'` prints nothing.
*   `grep -n 'runs-on' .github/workflows/ci.yml` shows only `ubuntu-26.04`, and `git grep -n -i -e homelab -e 'runs-on: seawall' -- . ':!docs/tasks'` prints nothing.
*   `ci.yml` parses as YAML, every `uses:` still names a 40-character commit sha, and `grep -c 'curl '` still equals `grep -c 'sha256sum -c'`.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.
*   The `ci` run of the pull request passes on a GitHub-hosted runner, and its log shows `check.sh: PASS <sha>`.
*   The section "Privacy check" holds every command above with its result.

## Blind-spot risks

*   [✅ VERIFIED] GitHub-hosted runners start jobs for `seawallhq/seawall` while it is still private. Evidence: run 50058382769 started and passed (see the empirical-test change target). The M0-C record says that they did not start jobs for the old personal account. It is not known whether the organization has Actions minutes for a private repository. Scheduled test: the empirical-test change target. When the job stays queued or fails to start for billing, the builder escalates, because the acceptance criterion needs a passing run.
*   [✅ VERIFIED] GitHub-hosted Linux runners expose `/dev/kvm` to the job, which the design states, with the udev rule that grants the job user access. Source: the GitHub changelog of 2024-04-02, "Hardware accelerated Android virtualization now available" (https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/): the 2-vCPU GitHub-hosted Linux runners can use hardware acceleration, after the udev rule `KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"`. The first range test task proves it with a run. This task adds no range test.
*   [✅ VERIFIED] The `ubuntu-26.04` image runs the pinned installs unchanged, as run 50058382769 on image version 20261129.15.1 shows: `actions/setup-python` has a Linux build of Python 3.15.3 for Ubuntu 26.04 (`python-3.15.3-linux-26.04-x64.tar.gz` in the versions manifest of `actions/python-versions`, checked on 2026-12-17), `actions/setup-node` installs the generic Linux build of Node.js, the apt step's package names exist on Ubuntu 26.04, and the image's own older shellcheck, jq and Node.js come after the pinned ones on `PATH`, because the install steps add theirs through `GITHUB_PATH`. Scheduled test: the empirical-test change target, whose log shows each pinned version.
*   [⏳ ACK] Private vulnerability reporting is turned on for the repository. It is a repository setting outside this tree. The owner turns it on with the switch to public, next to the merge queue, as "After the merge" says.

## Pre-review exclusions

*   The records of merged tasks keep `filipeaaoliveira/seawall` and the homelab runner: they record what happened.
*   No history rewrite: a privacy finding goes to the owner.
*   Making the repository public, turning on the merge queue and private vulnerability reporting, and removing the `seawall` runner set from the homelab repository are for the coordinator and the owner after the merge.
*   No `integration` workflow and no range test: they belong to a later task ("The integration check"). No gate file changes, so the checklist has no `## Gate changes` section.
*   No version change: the pinned actions and tools of `ci.yml` stay as M0-C set them on the same day (rule 20 covers only pins that a change adds or updates).

## After the merge (coordinator and owner)

*   Before the switch, the coordinator escalates the item on commit 845530f (see "Privacy check") to the owner. The owner removes the address and the SSH user from that commit on the local branch `task/test-2320` before that branch is ever pushed.
*   On the day of the switch, before it, the owner or the coordinator reruns the searches of "What the switch to public also exposes" over every `ci` run log and pull request comment added since this scan, and over the head and the force-push `before` commits of every open pull request, such as pull request 8 (`task/test-2319`). A finding goes to the owner before the switch.
*   Make the repository public and turn on private vulnerability reporting.
*   Remove the `seawall` runner set from the homelab repository.
*   A follow-up task adapts `scripts/merge.sh` and rule 8 to the merge queue: with the queue required, its `gh pr merge --squash --match-head-commit` call queues the pull request instead of merging it, and the merged-tree check runs too early.
*   Only after that follow-up task merges, turn on the merge queue with the `ci` check `check` required.

## Known risks

*   Spec review round 2, [P1]: the empirical-test change target named `ubuntu-24.04` while `ci.yml` moves to `ubuntu-26.04`. The checklist now names `ubuntu-26.04` and asks for the image name and version from the run log. No spec round checked the fix. The diff reviewer checks that the recorded run ran on `ubuntu-26.04`.

## Privacy check

Run on 2026-12-17 by the exec step, from the task worktree, with gitleaks 8.30.1. The scan files stayed in `<scratchpad>/privacy/`, outside the repository.

Refs and commits:

*   `git fetch origin '+refs/heads/*:refs/remotes/origin/*' '+refs/pull/*/head:refs/remotes/origin/pr/*'` fetched every branch and the heads of pull requests 1 to 8. The head of pull request 8 (`refs/pull/8/head`, d04d0ef) is also the branch `task/test-2319`, which the `refs/heads/*` fetch covered. The clone then had 29 refs: the origin branches and pull request heads, and the local task branches of the shared clone, which are a superset of what `origin` serves.
*   `gh api repos/seawallhq/seawall/issues/<n>/timeline` for each of the 8 pull requests gave 6 `head_ref_force_pushed` events. All 6 `before` commits were already in the clone. They are passed as `<force-push befores>` below.
*   `git rev-list --all <force-push befores> | sort -u | wc -l` gave 111 commits.

Commands over the history. `<befores>` stands for the 6 force-push `before` commits, and `<owner host names>` for the list file.

```text example
gitleaks git --log-opts="--all <befores>" --redact --no-banner .
git log --all <befores> --format='%an <%ae>%n%cn <%ce>' | sort -u
git log --all <befores> -p --text > H; git log --all <befores> --format=%B > M
grep -nE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' H M | grep -vE 'users\.noreply\.github\.com|@example\.(com|org|net)'
grep -nE '(^|[^A-Za-z0-9._~-])/(Users|home|private|tmp|root|var/folders)/|[A-Za-z]:\\Users\\' H M
grep -nE '\b(10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+)\b|\.(local|lan|home\.arpa|internal)\b|\b[fF][dD][0-9a-fA-F]{2}:[0-9a-fA-F:]+' H M
grep -nFi -f <owner host names> H M
grep -nE 'ghp_|gho_|ghs_|github_pat_|xox[abp]-|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY' H M
```

Results (hits in the patches, then in the commit messages):

| Search | Hits | Judgment |
|---|---|---|
| Secrets (gitleaks) | 1 | Fixture or example: rule `generic-api-key` in commit bbcef8c, `docs/tasks/test-2322/egm_lite_checklist.md` line 18, matches the words "key exchange" in a sentence on the crypto back end of `russh`. Not a secret. The commit is on the local branch `task/test-2322` only. |
| Identities | 2 | Both public: the owner's GitHub no-reply address, and `noreply@github.com` for the squash merges. |
| Email addresses | 0 and 0 | None. |
| Local absolute paths | 9 and 0 | Fixtures: all 9 in commit 436b11a, `scripts/tests/test_check_docs.sh`, where the test expects the bare prefix of the macOS home folders, with no user name, in the output of `scripts/check_docs.py`. |
| Home-network addresses | 40 and 0 | 39 are fixtures or examples: `10.0.0.x` and `192.168.1.0/24` test inputs in commit cb603f1 (`helper/tests/refused_input.sh`, `helper/install.md`, `docs/tasks/test-2319/egm_lite_checklist.md`), the same inputs in commits 57b97d3 and d352f2d (`docs/tasks/test-2319/`), `10.0.0.0/8` examples in commits 0400b5a, 32e91ad and 082b878 (`docs/tasks/test-2318/`), the Docker default bridge address `172.17.0.4` in a sample nft table in commit cb603f1, and the search patterns themselves in commit 81de7fa (`docs/tasks/test-2328/`). 1 is an item for the owner, below. |
| Owner host names and domains | 0 and 0 | None. `<owner host names>` holds 24 entries: the domains and host names of the ingress, certificate and DNS configuration of the local clone of the homelab repository, and this machine's own names. |
| Tokens | 2 and 0 | Examples: the search pattern itself, in this checklist (commits ba23785 and 81de7fa). |

What the switch to public also exposes:

*   Pull requests: `gh pr list --state all --json number,title,body` and, for each of the 8 pull requests, `gh api repos/seawallhq/seawall/pulls/<n>/comments`, `.../issues/<n>/comments` and `.../pulls/<n>/reviews` went into one file. The email, path, address, token and host-name searches above gave 0 hits each, and `gitleaks dir --redact` over the file found no leaks.
*   `ci` run logs: `gh run view <id> --log` for the 4 finished runs (50051785673, 50053190186, 50054153697, 50055173876). The email, address, token and host-name searches gave 0 hits. The path search gave 66 to 69 hits per run, all paths inside the runner pod, such as the checkout folder `<runner home>/_work/seawall/seawall`. The "Set up job" section names the runner pod, `seawall-runner-<suffix>`, as runner and machine name, with no host name or address of the node. Run 50056743178 of pull request 8 (head d04d0ef, `task/test-2319`, conclusion `failure`) was still running at the time of the scan. The code-review fixes scanned its log once it had finished: the email, address, token and host-name searches gave 0 hits, `gitleaks dir --redact` found no leaks, and the path search gave 69 hits, all inside the runner pod (`<runner home>`) or a temporary folder of the test run. The "Set up job" section names the runner pod, `seawall-runner-<suffix>`, as for the other runs. The host-name list for that scan was rebuilt from the same homelab configuration and this machine's names, with 14 entries, because the first list file was gone. At that time, pull request 8 had no force-push event, no review comment and no issue comment.

Result: no finding in the history that `origin` serves, in the pull request text or in the finished run logs. For the owner:

*   Finding: commit 845530f, `docs/tasks/test-2320/egm_lite_checklist.md`, names a home-network address and the SSH user of the range on the owner's first node. At the time of the scan, the commit was on the local branch `task/test-2320` only and on no `origin` ref, so the switch to public does not expose it. A push of that branch publishes it. No history rewrite here.
*   The `ci` runs name the pod of the `seawall` runner set. The owner decides whether to delete those runs before the switch.

## Code-review fixes

*   Finding 1 (run 50056743178 and later pull request 8 pushes not scanned): scanned the run log, recorded the result in "Privacy check", and added the rescan before the switch under "After the merge".
*   Finding 2 (commit 845530f on `task/test-2320` has no guard): added the owner step and the escalation before the switch under "After the merge".
*   Finding 3 (merge queue before the `scripts/merge.sh` follow-up): reordered "After the merge", so the merge queue is turned on only after that follow-up merges.
*   Finding 4 (empirical `ci` run not recorded): recorded run 50058382769 in the empirical-test change target and checked it. The two `[⏳ ACK]` items on the organization's Actions minutes and the `ubuntu-26.04` image are now `[✅ VERIFIED]`.
*   Finding 5 (present tense for the `integration` workflow): `AGENTS.md` now says "When it exists, the `integration` workflow runs them". The [P3] entry left `followups.md`.
*   Finding 7 (pull request count): "Refs and commits" now says that the fetch covered the heads of pull requests 1 to 8, and how.

Spec review: required

## Handoff

*   Step done: code-review fixes (findings 1 to 5 and 7, see "Code-review fixes"). Finding 6 stays in `followups.md`.
*   Head: the commit "fix: code-review fixes of TEST-2328". Last reviewed head: d1bf8906874fbf156ec199374dd737906038cef9.
*   Next step: the fix-diff round (rule 16) on `git diff d1bf8906874fbf156ec199374dd737906038cef9`.
*   Files to read: this checklist, `code-review.md`, `diff-review.md`, `followups.md`.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
