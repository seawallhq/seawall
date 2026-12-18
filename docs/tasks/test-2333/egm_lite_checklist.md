# Checklist: Stop the Dagger pilot and add sccache to CI

Macro task: 01a28470-a6af-7869-a938-32cdbdd4a84d
Task id: test-2333
Branch: task/test-2333
Review baseline: 3dab3c16ce52301c34e0f825c9ffebc016ad9d83
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Target Files to Create/Modify" > "1. Repository root (M0)" (the `ci.yml` line), and [dagger-pilot.md](../../dagger-pilot.md) "Recommendation", "sccache in CI on the homelab store" and "Method"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the `ci.yml` paragraph), rule 8 (Merging: `ci.yml` is not a gate file, and `scripts/merge.sh` reads the `merge_group` run of the job `check`), rule 18 (Documentation is part of the change), rule 20 (Newest versions)

## Goal

The pilot of TEST-2326 ([docs/dagger-pilot.md](../../dagger-pilot.md)) recommends stopping Dagger for now and using sccache in CI. The owner accepted the recommendation. CI now runs on GitHub-hosted runners, so the sccache store is the GitHub Actions cache (the sccache GHA backend), not the homelab store. This task removes the Dagger workspace, adds sccache with the Actions cache to the `ci` workflow, and records the CI times before and after in the pilot page.

## Checked on 2026-12-18

*   The Dagger files in the tree are `.dagger/modules/seawall-checks/dagger-module.toml`, `.dagger/modules/seawall-checks/main.dang`, `dagger.toml` and `dagger.lock`. No script, hook, workflow, `.gitignore`, `.gitleaks.toml` or `deny.toml` names them (`git grep -i dagger` outside `docs/`). No Markdown link points at them, so `scripts/check_docs.py` loses no link target.
*   `README.md` links the pilot page with the words "The Dagger and sccache pilot, with its recommendation". That stays true, so `README.md` does not change.
*   `ci.yml` triggers on `pull_request` and `merge_group` only. Its one job `check` installs each tool at a pinned version and runs `scripts/check.sh`. The recent `ci` runs took about 2 minutes each (for example run 50081563240 on `task/test-2334`: 1 minute 58 seconds).
*   GitHub's cache rule: a run can restore caches of its own ref and of the default branch. With no `ci` run on `main`, every pull request starts with an empty cache, and a `merge_group` run writes to the `gh-readonly-queue/...` ref, which no pull request can read.
*   Newest releases today: sccache `v0.21.0` (2026-12-04), `mozilla-actions/sccache-action` `v0.0.11` (2026-07-29), from `gh api .../releases/latest`.

## Change targets

- [ ] Delete `.dagger/modules/seawall-checks/dagger-module.toml`, `.dagger/modules/seawall-checks/main.dang`, `dagger.toml` and `dagger.lock`, so that `.dagger/` no longer exists. The pilot's module stays in the history, at commit f849ffc.
- [ ] [.github/workflows/ci.yml](../../../.github/workflows/ci.yml) (modify):
    *   Triggers: add `push` with `branches: [main]`, so that `main` holds a cache that every pull request can restore. The `merge_group` and `pull_request` triggers stay. `scripts/merge.sh` filters the check runs of the merge commit by event `merge_group`, so a `push` run on the same commit does not change what it accepts. The `concurrency` group of a push is `ci-refs/heads/main`.
    *   A step "Install sccache", after "Install jq": `mozilla-actions/sccache-action` pinned by the commit sha of its newest release, with a `# v<version>` comment, and `version: v0.21.0`. The action puts sccache on `PATH` and exports `ACTIONS_RESULTS_URL` and `ACTIONS_RUNTIME_TOKEN`, which the GHA backend needs and which a `run:` step does not get by itself.
    *   The step "Run scripts/check.sh" gets `env:` `SCCACHE_GHA_ENABLED: "true"`, `RUSTC_WRAPPER: sccache` and `CARGO_INCREMENTAL: "0"`, and `SCCACHE_IGNORE_SERVER_IO_ERROR: "1"` when the sccache docs give it the meaning "compile locally when the store fails". Only that step gets them, so the install steps never call sccache.
    *   The step "Run scripts/check.sh" ends with `sccache --show-stats`, also when `scripts/check.sh` fails, and then exits with the status of `scripts/check.sh`. The statistics come from the server that the check started, and their hit rate is what `ci-times.md` records. No separate statistics step: in a later step, `sccache --show-stats` starts a new server when the old one has stopped, and prints zeros. When the action also prints statistics in its post step, that is a second source only.
    *   The top comment says that the job caches Rust compile output in the GitHub Actions cache through sccache, why `main` runs the job on push, and that a cache miss or a cache failure changes the time only, never the result. The comment above `timeout-minutes` stays true for a cold cache.
- [ ] [docs/dagger-pilot.md](../../dagger-pilot.md) (modify, rule 18):
    *   The opening: the owner accepted the recommendation, and TEST-2333 removed the Dagger files. They stay in the history at commit f849ffc.
    *   "Recommendation": keep the pilot's text, and add one paragraph on what changed after it. CI moved to GitHub-hosted runners (TEST-2328), so sccache uses the GitHub Actions cache instead of the homelab store, and the `workflow_dispatch` measurement on harnok's runner set is not needed.
    *   Replace "sccache in CI on the homelab store" with a section "sccache in CI" that says how `ci.yml` sets it up, and a table of CI times before this task (the job time and the `scripts/check.sh` step time of the last five `pull_request` runs of `ci` before this task, from `gh run view --json jobs`). For the times after, it links `docs/tasks/test-2333/ci-times.md` in the records folder of TEST-2333: the runs with sccache exist only after the pull request is open, which is after the last diff round, so the pilot page never changes after the first `ci` run (rule 5). The paragraph on Dagger on harnok's runners goes.
    *   "Method": the pin table and the module paragraph say that the module was removed, so no reader looks for `.dagger/` in the tree.
- [ ] `docs/tasks/test-2333/ci-times.md` (create at exec, records folder): the same "before" table as the pilot page, and an "after" table that is empty until the empirical test below fills it. It exists at the diff review, so the pilot page's link to it resolves.
- [ ] [AGENTS.md](../../../AGENTS.md) "Build and test", the `ci.yml` paragraph (modify, rule 18): the job also runs on each push to `main`, installs sccache at a pinned version, and caches Rust compile output in the GitHub Actions cache. A cache miss changes only the time.
- [ ] [seawall.md](../../designs/seawall.md) "1. Repository root (M0)", the `ci.yml` line (modify, rule 18): "on pull requests, in the merge queue and on pushes to `main`", with sccache on the GitHub Actions cache.
- [ ] [scripts/tests/test_merge_queue.sh](../../../scripts/tests/test_merge_queue.sh) (modify): add the case `check github-actions success 77|push .github/workflows/ci.yml MC|refuse`, next to the `merge_group` cases, so that a `push` run of `ci` on the merge commit is shown not to satisfy `scripts/merge.sh`. `scripts/merge.sh` does not change.
- [ ] Rule 20 at exec: the newest stable sccache and `mozilla-actions/sccache-action` releases on the day, at their release pages. The action is pinned by the commit sha of its release tag.
- [ ] Writing audit at exec for `docs/dagger-pilot.md`, the changed `ci.yml` paragraph of `AGENTS.md` and the changed `ci.yml` line of `docs/designs/seawall.md`: better-writing, no-ai-slop and humanizer in that order, recorded per document under "## Writing audit".
- [ ] Targeted checks while iterating: a YAML parse of `ci.yml`, `actionlint` when it is installed, `scripts/check_docs.py`, and `git grep -i dagger` outside `docs/` printing nothing.
- [ ] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.
- [ ] Empirical test after the push: the first `ci` run of this pull request (cold cache, writes the cache) and one `gh run rerun` of it (warm cache). Both pass, and the rerun's statistics show cache hits. Record both run ids, times and statistics in `docs/tasks/test-2333/ci-times.md` only, never in the pilot page or another file outside the records folder. Owner and order: the coordinator, after the runner returns `ready` and before `scripts/merge.sh`, waits for the first `ci` run with `gh run watch <id> --exit-status`, reruns it and waits again, then commits `ci-times.md` alone (records folder, no review round), runs `scripts/check.sh` on the clean tree, pushes and updates the `check.sh: PASS` line of the pull request body (rule 7). The records commit is pushed only after the rerun has finished: `concurrency` cancels a run in progress.

## Test plan

*   `ci.yml` parses as YAML, every `uses:` names a 40-character commit sha, and no `${{ }}` expression appears inside a `run:` block.
*   The `ci` run of the pull request passes with a cold cache, and its rerun passes with cache hits (the empirical test above).
*   With sccache, a clippy warning still fails `scripts/check.sh` on a warm cache: checked locally at exec with sccache `v0.21.0` on a local disk cache, with a temporary warning in `crates/evidence`, then reverted.
*   `scripts/tests/test_merge_queue.sh` passes with the new `push` case.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   [⚠️ UNVERIFIED] The GHA backend reads `SCCACHE_GHA_ENABLED`, `ACTIONS_RESULTS_URL` and `ACTIONS_RUNTIME_TOKEN`, and `mozilla-actions/sccache-action` exports the two `ACTIONS_*` variables for later steps. Verification at exec: `docs/GHA.md` of sccache `v0.21.0` and the action's source at the pinned sha.
*   [⚠️ UNVERIFIED] `SCCACHE_IGNORE_SERVER_IO_ERROR=1` makes sccache compile locally when the store fails, instead of failing the build. Verification at exec: the sccache `v0.21.0` docs. When the docs do not say so, the variable is left out and the risk is recorded here.
*   [⚠️ UNVERIFIED] sccache replays the compiler's warnings on a cache hit, so `cargo clippy -- -D warnings` still fails on a warm cache. Verification at exec: the local test in the test plan.
*   [⚠️ UNVERIFIED] Whether `mozilla-actions/sccache-action` checks the checksum of the sccache binary it downloads. Verification at exec: its source. When it does not, the checklist records the gap, and the `ci.yml` top comment says that sccache is the one tool not checked by SHA-256 (the alternative install is in `followups.md`). The other tools of `ci.yml` are checked by SHA-256.
*   [⏳ ACK] A pull request from a fork writes only to its own ref's cache scope, so it cannot change the cache that `main` and other pull requests read. Verification at exec: GitHub's cache documentation ("Restrictions for accessing a cache").
*   [⏳ ACK] A `push` run on `main` writes the cache that the next pull request restores. The first pull request after this task merges shows it. The coordinator records its `ci` time in the Macro report.

## Pre-review exclusions

*   The homelab store, harnok's runner set and the `workflow_dispatch` measurement of the pilot's "smallest next task" are dropped: CI no longer runs there.
*   `scripts/check.sh` stays as it is. sccache is not required on a laptop, and `check.sh` sets no sccache variable.
*   `.github/workflows/records.yml` builds no Rust and does not change.
*   `ci.yml` is not a gate file (rule 8), so the checklist has no `## Gate changes` section.
*   No other tool pin in `ci.yml` changes.

## Writing audit

To be filled at exec.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: required

## Handoff

*   Step done: triage of spec review round 2 (LGTM; 2 P2 fixed in this checklist, 1 P2 partly fixed, 1 P2 and 1 P3 in followups.md).
*   Head: the commit "docs: triage of spec review round 2 of TEST-2333".
*   Next: exec of the change targets.
*   Read: docs/tasks/test-2333/egm_lite_checklist.md, docs/tasks/test-2333/followups.md.
