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

- [x] Delete `.dagger/modules/seawall-checks/dagger-module.toml`, `.dagger/modules/seawall-checks/main.dang`, `dagger.toml` and `dagger.lock`, so that `.dagger/` no longer exists. The pilot's module stays in the history, at commit f849ffc.
- [x] [.github/workflows/ci.yml](../../../.github/workflows/ci.yml) (modify):
    *   Triggers: add `push` with `branches: [main]`, so that `main` holds a cache that every pull request can restore. The `merge_group` and `pull_request` triggers stay. `scripts/merge.sh` filters the check runs of the merge commit by event `merge_group`, so a `push` run on the same commit does not change what it accepts. The `concurrency` group of a push is `ci-refs/heads/main`.
    *   A step "Install sccache", after "Install jq": `mozilla-actions/sccache-action` pinned by the commit sha of its newest release, with a `# v<version>` comment, and `version: v0.21.0`. The action puts sccache on `PATH` and exports `ACTIONS_RESULTS_URL` and `ACTIONS_RUNTIME_TOKEN`, which the GHA backend needs and which a `run:` step does not get by itself.
    *   The step "Run scripts/check.sh" gets `env:` `SCCACHE_GHA_ENABLED: "true"`, `RUSTC_WRAPPER: sccache` and `CARGO_INCREMENTAL: "0"`, and `SCCACHE_IGNORE_SERVER_IO_ERROR: "1"` when the sccache docs give it the meaning "compile locally when the store fails". Only that step gets them, so the install steps never call sccache.
    *   The step "Run scripts/check.sh" ends with `sccache --show-stats`, also when `scripts/check.sh` fails, and then exits with the status of `scripts/check.sh`. The statistics come from the server that the check started, and their hit rate is what `ci-times.md` records. No separate statistics step: in a later step, `sccache --show-stats` starts a new server when the old one has stopped, and prints zeros. When the action also prints statistics in its post step, that is a second source only.
    *   The top comment says that the job caches Rust compile output in the GitHub Actions cache through sccache, why `main` runs the job on push, and that a cache miss or a cache failure changes the time only, never the result. The comment above `timeout-minutes` stays true for a cold cache.
- [x] [docs/dagger-pilot.md](../../dagger-pilot.md) (modify, rule 18):
    *   The opening: the owner accepted the recommendation, and TEST-2333 removed the Dagger files. They stay in the history at commit f849ffc.
    *   "Recommendation": keep the pilot's text, and add one paragraph on what changed after it. CI moved to GitHub-hosted runners (TEST-2328), so sccache uses the GitHub Actions cache instead of the homelab store, and the `workflow_dispatch` measurement on harnok's runner set is not needed.
    *   Replace "sccache in CI on the homelab store" with a section "sccache in CI" that says how `ci.yml` sets it up, and a table of CI times before this task (the job time and the `scripts/check.sh` step time of the last five `pull_request` runs of `ci` before this task, from `gh run view --json jobs`). For the times after, it links `docs/tasks/test-2333/ci-times.md` in the records folder of TEST-2333: the runs with sccache exist only after the pull request is open, which is after the last diff round, so the pilot page never changes after the first `ci` run (rule 5). The paragraph on Dagger on harnok's runners goes.
    *   "Method": the pin table and the module paragraph say that the module was removed, so no reader looks for `.dagger/` in the tree.
- [x] `docs/tasks/test-2333/ci-times.md` (create at exec, records folder): the same "before" table as the pilot page, and an "after" table that is empty until the empirical test below fills it. It exists at the diff review, so the pilot page's link to it resolves.
- [x] [AGENTS.md](../../../AGENTS.md) "Build and test", the `ci.yml` paragraph (modify, rule 18): the job also runs on each push to `main`, installs sccache at a pinned version, and caches Rust compile output in the GitHub Actions cache. A cache miss changes only the time.
- [x] [seawall.md](../../designs/seawall.md) "1. Repository root (M0)", the `ci.yml` line (modify, rule 18): "on pull requests, in the merge queue and on pushes to `main`", with sccache on the GitHub Actions cache.
- [x] [scripts/tests/test_merge_queue.sh](../../../scripts/tests/test_merge_queue.sh) (modify): add the case `check github-actions success 77|push .github/workflows/ci.yml MC|refuse`, next to the `merge_group` cases, so that a `push` run of `ci` on the merge commit is shown not to satisfy `scripts/merge.sh`. `scripts/merge.sh` does not change.
- [x] Rule 20 at exec: the newest stable sccache and `mozilla-actions/sccache-action` releases on the day, at their release pages. The action is pinned by the commit sha of its release tag. Checked on 2026-12-18: sccache `v0.21.0`, the action `v0.0.11`, whose annotated tag fd02668681acd5f960e1372061bee5e3e987195c points at commit fc920bf0ec8de6ee65d409111f7ec508035751ba.
- [x] Writing audit at exec for `docs/dagger-pilot.md`, the changed `ci.yml` paragraph of `AGENTS.md` and the changed `ci.yml` line of `docs/designs/seawall.md`: better-writing, no-ai-slop and humanizer in that order, recorded per document under "## Writing audit".
- [x] Targeted checks while iterating: a YAML parse of `ci.yml`, `actionlint` when it is installed, `scripts/check_docs.py`, and `git grep -i dagger` outside `docs/` printing nothing. Result: Ruby's YAML parser and `actionlint` parse the file. `actionlint` reports only the runner label `ubuntu-26.04`, which its label list does not know yet and which this task does not change. `scripts/check_docs.py` passes. `git grep -i dagger` outside `docs/` prints only `README.md`, whose link text names the pilot page and stays (see "Checked on 2026-12-18").
- [x] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`. Result at 714912658cd1b1de8455aa07a3f0fdb3af327e20: a clean PASS.
- [ ] Empirical test after the push: the first `ci` run of this pull request (cold cache, writes the cache) and one `gh run rerun` of it (warm cache). Both pass, and the rerun's statistics show cache hits. Record both run ids, times and statistics in `docs/tasks/test-2333/ci-times.md` only, never in the pilot page or another file outside the records folder. Owner and order: the coordinator, after the runner returns `ready` and before `scripts/merge.sh`, waits for the first `ci` run with `gh run watch <id> --exit-status`, reruns it and waits again, then commits `ci-times.md` alone (records folder, no review round), runs `scripts/check.sh` on the clean tree, pushes and updates the `check.sh: PASS` line of the pull request body (rule 7). The records commit is pushed only after the rerun has finished: `concurrency` cancels a run in progress.

## Test plan

*   `ci.yml` parses as YAML, every `uses:` names a 40-character commit sha, and no `${{ }}` expression appears inside a `run:` block.
*   The `ci` run of the pull request passes with a cold cache, and its rerun passes with cache hits (the empirical test above).
*   With sccache, a clippy warning still fails `scripts/check.sh` on a warm cache: checked locally at exec with sccache `v0.21.0` on a local disk cache, with a temporary warning in `crates/evidence`, then reverted.
*   `scripts/tests/test_merge_queue.sh` passes with the new `push` case.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   Verified at exec: the GHA backend reads `SCCACHE_GHA_ENABLED` and needs `ACTIONS_RESULTS_URL` and `ACTIONS_RUNTIME_TOKEN` (`docs/GHA.md` of sccache `v0.21.0`). `SCCACHE_GHA_ENABLED` accepts `true`, `on` or `1` (`bool_from_env_var` in `src/config.rs` of `v0.21.0`). `src/setup.ts` of `mozilla-actions/sccache-action` at fc920bf0ec8de6ee65d409111f7ec508035751ba (`v0.0.11`) exports both variables with `core.exportVariable`, puts sccache on `PATH` and sets `SCCACHE_PATH`.
*   Verified at exec, with a narrower meaning: the sccache `v0.21.0` README says that with `SCCACHE_IGNORE_SERVER_IO_ERROR=1` sccache "gracefully failover to the local compiler" when it fails to communicate with its server, and `src/commands.rs` compiles locally when the server cannot start or its answer cannot be read. A server that cannot start because the store fails at startup is covered. A store failure during a build is not an I/O error of the client: `docs/GHA.md` says that the build continues when the service rate-limits, and the compile counts as a miss. The variable stays in `ci.yml`.
*   Verified at exec: `cargo clippy --workspace --all-targets --locked -- -D warnings` with sccache `v0.21.0` on a local disk cache and `CARGO_INCREMENTAL=0`. Clean tree, cold: exit 0, 126 misses. With a `useless_vec` function added to `crates/evidence/src/lib.rs` and a new empty `target` directory: exit 101, 113 hits, 12 misses. Again with a new `target` directory: exit 101, the same counts. sccache does not cache a failed compile, so the warned crate misses every time. After the revert: exit 0. The edit was reverted with `git checkout`.
*   Verified at exec, with a gap: `downloadSCCache` in `src/setup.ts` of the action at the pinned sha downloads `<archive>.sha256` from the same sccache release and fails the step when the SHA-256 differs. That checks the download, not against a pin in this repository. The `ci.yml` top comment says that sccache is the one tool not checked against a SHA-256 pin in the file. The alternative install is in `followups.md`.
*   Verified at exec: a `pull_request` run, from a fork or not, writes only to its own ref's cache scope, so it cannot change the cache that `main` and other pull requests read. GitHub's "Dependency caching" reference, "Restrictions for accessing a cache": a cache that a `pull_request` run creates is created for the merge ref (`refs/pull/.../merge`), and a run cannot restore caches of child or sibling branches. Not checked: the section "Cache access for low-trust workflow triggers" of the same page.
*   [⏳ ACK] A `push` run on `main` writes the cache that the next pull request restores. The first pull request after this task merges shows it. The coordinator records its `ci` time in the Macro report.

## Pre-review exclusions

*   The homelab store, harnok's runner set and the `workflow_dispatch` measurement of the pilot's "smallest next task" are dropped: CI no longer runs there.
*   `scripts/check.sh` stays as it is. sccache is not required on a laptop, and `check.sh` sets no sccache variable.
*   `.github/workflows/records.yml` builds no Rust and does not change.
*   `ci.yml` is not a gate file (rule 8), so the checklist has no `## Gate changes` section.
*   No other tool pin in `ci.yml` changes.

## Writing audit

*   `docs/dagger-pilot.md` (the opening, the new paragraph of "Recommendation", the section "sccache in CI" and "Method"):
    *   better-writing: concept page. Split a 24-word sentence in the "Recommendation" paragraph. Turned the fragment above the "before" table into sentences. Put the module paragraph of "Method" in the past tense, because the module is removed. `scripts/check_docs.py` flagged a banned connective twice, and both became "So".
    *   no-ai-slop: replaced the contrast "changes the time of the job, never its result" with a plain statement. No banned words, dashes or closers found.
    *   humanizer: rewrote the sentence that described the "before" table instead of the runs (§25). Removed a repeat of "The owner accepted the recommendation" at the top of "sccache in CI".
*   `AGENTS.md`, the `ci.yml` paragraph:
    *   better-writing: the three new sentences are within 22 words. No change.
    *   no-ai-slop: replaced "changes only the time of the job, never its result" with a plain statement.
    *   humanizer: no change.
*   `docs/designs/seawall.md`, the `ci.yml` line:
    *   better-writing: one list item in the style of its neighbours. No change.
    *   no-ai-slop: no change.
    *   humanizer: no change.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: required

## Handoff

*   Step done: triage of diff review round 1 (LGTM, reviewed head 7723c855eea434a8c67e159efa6592cc9fa0c89a). Records only after it.
*   Head: the commit "docs: triage of diff review round 1 of TEST-2333".
*   Next: open the pull request and run the code review.
*   Read: docs/tasks/test-2333/diff-review.md, docs/tasks/test-2333/followups.md.
