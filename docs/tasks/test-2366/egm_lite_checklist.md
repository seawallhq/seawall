# Checklist: Release workflow (CL0 task 12)

Macro task: 01a28b86-dc76-7d29-99d2-ae03e009ef57
Task id: test-2366
Branch: task/test-2366
Review baseline: cfe74a978d5144acfc1f8eeffecc33b7393c49cb
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, HS2, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined" (the `release-check` row, CL6), "CL0 Rust helper" ("Pass when", "Start check", "Interfaces", "Tasks." task 12, and task 8 for what it left), "The Rust helper" ("Reproducible builds", "`helper/SHA256SUMS`", "Rebuild and compare"), "Threat model", "Testing" (the `release-check` line), "CL8" task 11 (which later adds `release-check --tag` to the workflow), [check-library-answers.md](../../check-library-answers.md) "A6"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" ("The integration check": the change is heavy, `.github/workflows/` is not a light path), rule 3 (Records), rule 8 (the gate files and `## Gate changes`: `release.yml` is not in the gate list of `scripts/merge.sh`, but the design marks the task **gate** and the owner accepts it), rule 9 (Pushing: the pre-push hook and a tag push), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-H, TEST-2362, CL0 task 8, is on `main` at cfe74a9), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit of `CONTRIBUTING.md`), rule 20 (Newest versions: the runner image and `actions/checkout` by commit sha)

## Goal

Add `.github/workflows/release.yml`, which publishes a GitHub release for a pushed version tag `vX.Y.Z`. The job installs the Rust toolchain through the rustup that `integration.yml` pins, rebuilds both static helpers with `cargo run --locked -p xtask -- helper-build --check`, and only when the bytes match `helper/SHA256SUMS` runs `gh release create "$GITHUB_REF_NAME" --verify-tag` with `seawall-helper-x86_64`, `seawall-helper-aarch64`, `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`. `CONTRIBUTING.md` says how a release is made, with the HS2 rotation task before the tag.

## Dependency

M3-H (TEST-2362, CL0 task 8, "Needs: 8") merged as cfe74a9, the review baseline. The branch starts at cfe74a9 with a clean tree. `release-check --tag` is a CL6 interface ("Shared interfaces", and CL8 task 11 modifies `release.yml` to run it), so this task does not run it and does not wait for it. No code of an unmerged task is needed.

## Decisions

*   **Trigger.** `on: push: tags: ['v[0-9]+.[0-9]+.[0-9]+']`, GitHub's filter pattern for the design's tag form. No `workflow_dispatch`, no branch trigger.
*   **Permissions.** Top-level `permissions: {}`. The one job `release` has `permissions: contents: write`, and nothing else has write. `actions/checkout` runs with `persist-credentials: false` and `fetch-depth: 0`. `gh` gets the token as `GH_TOKEN: ${{ github.token }}` in the release step only, with `GH_REPO: ${{ github.repository }}`.
*   **Runner.** `ubuntu-26.04`, not the `ubuntu-24.04` of the task entry. `ci.yml`, `integration.yml` and `records.yml` run on `ubuntu-26.04`, A6 was measured there (check-library-answers.md, run 50446440022), [models_local_operation.md](../../designs/models_local_operation.md) gives `release.yml` on `ubuntu-26.04`, and rule 20 asks for the newest image. The helper is static and reproducible, so the host image does not change its bytes. The task entry of check_library.md task 12 is changed to `ubuntu-26.04` in this task.
*   **Rust.** The "Install Rust" step of `integration.yml`, copied with its `RUSTUP_VERSION: 1.29.4` and `RUSTUP_SHA256`: rustup-init checked with `sha256sum -c`, then `rustup toolchain install`, which installs the channel and both musl targets of `rust-toolchain.toml`. A comment says the pin follows `integration.yml`. The job has `timeout-minutes: 60`, as `integration.yml` has.
*   **Tagged commit on `main`.** Before the build, the job fetches `main` and fails with `::error::` when `$GITHUB_SHA` is not an ancestor of `origin/main` (`git merge-base --is-ancestor`). A release then only ships reviewed and merged code.
*   **Build and check.** `cargo run --locked -p xtask -- helper-build --check`. A failure fails the job before `gh release create`, so no release exists. The job then checks that `target/helper/seawall-helper-x86_64` and `target/helper/seawall-helper-aarch64` exist.
*   **Release.** `gh release create "$GITHUB_REF_NAME" --verify-tag --title "$GITHUB_REF_NAME"` with the two binaries, `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` as assets, named as in the repository. No notes generation beyond a fixed line that points to `helper/install.md` "Rebuild and compare" (`--notes`).
*   **Actions.** Only `actions/checkout`, pinned by the commit sha of its newest release on the day of the change (rule 20), with the version in a comment.
*   **Not a gate file of `scripts/merge.sh`.** The gate list (`integration.yml`, `scripts/check-integration.sh`, `scripts/lib/git-env.sh`) stays as it is. The design marks the task **gate** because it adds a token with `contents: write`, so the checklist has `## Gate changes` naming `.github/workflows/release.yml`, and the task waits for the owner's acceptance line.
*   **`CONTRIBUTING.md`.** A new section "Releases": the owner makes a release. (1) When `helper/SHA256SUMS` changed since the last release, a release task (HS2) first moves the lines of the last release, read with `git show <last tag>:helper/SHA256SUMS`, into `helper/SHA256SUMS.previous`, and adds or updates the version line of `docs/install.md`: one line that names the release tag to check out, which the first release task adds. It merges through the normal process. (2) The tag is a lightweight tag `vX.Y.Z` on a commit of `main`, pushed from a clean checkout of that commit, because the pre-push hook refuses any ref other than the checked-out `HEAD` and runs `scripts/check.sh`. (3) The workflow rebuilds, checks and publishes, and a failed check publishes nothing. When an upload fails and leaves a draft release, the owner deletes the draft with `gh release delete <tag>`, keeps the tag, and reruns the job. (4) Operators check a release with `helper/install.md` "Rebuild and compare".
*   **HS1, AN1, MS1.** No file of `crates/`, `Cargo.lock` or `rust-toolchain.toml` changes, so `helper/SHA256SUMS` stays. No assumption is settled. `MILESTONE` stays 0.

## Targets

- [ ] `.github/workflows/release.yml` (Create): as "Decisions" says, with a header comment in the style of `integration.yml` (what it does, who triggers it, the write token in one job, the design task).
- [ ] [CONTRIBUTING.md](../../../CONTRIBUTING.md) (Modify): the section "Releases" of "Decisions".
- [ ] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): task 12 says `ubuntu-26.04`.
- [ ] [AGENTS.md](../../../AGENTS.md) (Modify): one paragraph on `release.yml` in "Build and test": the trigger, the one job with `contents: write`, not a gate file of `scripts/merge.sh`, accepted by the owner.
- [ ] [docs/designs/seawall.md](../../designs/seawall.md) (Modify): one bullet for `.github/workflows/release.yml` in the workflow list of "1. Repository root (M0)".
- [ ] The newest release of `actions/checkout` and its commit sha checked at the project's release page on the day of the change, and the rustup pin compared with `integration.yml`.
- [ ] Writing audit (rule 18) of `CONTRIBUTING.md`: better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next, recorded under "## Writing audit".
- [ ] Targeted checks while iterating: a YAML parse of `release.yml` (`python3 -c` with `yaml`, or `ruby -ryaml`), `actionlint` when it is installed, `shellcheck` on the `run:` scripts extracted to a temporary file, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The `integration` run of the pull request: the change is heavy (`.github/workflows/` is not a light path), and it must stay green.
*   The `ci` run of the pull request: `scripts/check.sh` passes. The release workflow itself does not run on a pull request.

## Unverified blind-spot risks

*   [⚠️ UNVERIFIED] GitHub accepts an empty file as a release asset, since `helper/SHA256SUMS.previous` has no line before the first release that changes the helper. Exec checks GitHub's REST documentation for release assets and the `gh release create` source. If an empty asset is refused, the workflow uploads `.previous` only when it is non-empty, and `CONTRIBUTING.md` and the release notes say so.
*   [⚠️ UNVERIFIED] The tag filter `v[0-9]+.[0-9]+.[0-9]+` matches `v1.2.3` and `v10.0.1` and not `v1.2` or `v1.2.3-rc1`, by GitHub's filter pattern cheat sheet. Exec quotes the documentation.
*   [⏳ ACK] The workflow cannot run before it is on `main` without pushing a version tag, and that publishes a release of the public repository. The first real release is its first run. Risk accepted: the `ci` job runs `helper-build --check` on `ubuntu-26.04` in every run, with rustup 1.29.3, and the toolchain comes from `rust-toolchain.toml` with either rustup pin, and a failure before `gh release create` publishes nothing.

## Pre-review exclusions

*   `release-check --tag` (CL6, added to the workflow by CL8 task 11).
*   The gateway, executor and command-line binaries in the release, and `docs/reproducible-builds.md`: [models_local_operation.md](../../designs/models_local_operation.md) defines them later.
*   Adding `release.yml` to the gate list of `scripts/merge.sh` or to AGENTS.md rule 8: the design does not ask for it.
*   Signed or annotated tags: the pre-push hook refuses a tag object that is not `HEAD`, and changing the hook is outside the task.
*   The HS2 rotation itself and the version line of `docs/install.md`: they belong to the release task of a version.

## Gate changes

The pull request adds this workflow, which the design marks **gate** (CL0 task 12). The owner's acceptance line goes here. The builder never writes it.

*   `.github/workflows/release.yml` (Create): a workflow on version tags whose one job has `permissions: contents: write` and publishes a GitHub release.

> **BLUF:** The change adds a workflow with a write token and rests on unverified GitHub behavior (an empty release asset, the tag filter) that cannot run before a real release, so a spec review comes before the build.

---

Spec review: required

## Handoff

*   Step done: triage of spec review round 1 (LGTM, 5 findings fixed in this checklist).
*   Head: the commit "docs: triage spec review round 1 of TEST-2366", parent b1e7e3755e8ea84ec6985429a89977ac3d6a87e5.
*   Next: exec of the targets.
*   Read: this checklist, spec-review.md, followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
