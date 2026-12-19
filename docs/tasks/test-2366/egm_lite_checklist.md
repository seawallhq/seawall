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
*   **Permissions.** Top-level `permissions: {}`. Two jobs (code review finding 1): `build` has `permissions: contents: read` and runs the cargo build, `publish` (`needs: build`) has `permissions: contents: write`, runs no cargo, and checks the downloaded helpers with `sha256sum --strict -c helper/SHA256SUMS` before it publishes. Nothing else has write. `actions/checkout` runs with `persist-credentials: false` and `fetch-depth: 0`. `gh` gets the token as `GH_TOKEN: ${{ github.token }}` in the release step only, with `GH_REPO: ${{ github.repository }}`.
*   **Runner.** `ubuntu-26.04`, not the `ubuntu-24.04` of the task entry. `ci.yml`, `integration.yml` and `records.yml` run on `ubuntu-26.04`, A6 was measured there (check-library-answers.md, run 50446440022), [models_local_operation.md](../../designs/models_local_operation.md) gives `release.yml` on `ubuntu-26.04`, and rule 20 asks for the newest image. The helper is static and reproducible, so the host image does not change its bytes. The task entry of check_library.md task 12 is changed to `ubuntu-26.04` in this task.
*   **Rust.** The "Install Rust" step of `integration.yml`, copied with its `RUSTUP_VERSION: 1.29.4` and `RUSTUP_SHA256`: rustup-init checked with `sha256sum -c`, then `rustup toolchain install`, which installs the channel and both musl targets of `rust-toolchain.toml`. A comment says the pin follows `integration.yml`. The job `build` has `timeout-minutes: 60`, as `integration.yml` has, and the job `publish` has 15.
*   **Tagged commit on `main`.** Before the build, the job fetches `main` and fails with `::error::` when `$GITHUB_SHA` is not an ancestor of `origin/main` (`git merge-base --is-ancestor`). A release then only ships reviewed and merged code.
*   **Build and check.** `cargo run --locked -p xtask -- helper-build --check`. A failure fails the job before `gh release create`, so no release exists. The job then checks that `target/helper/seawall-helper-x86_64` and `target/helper/seawall-helper-aarch64` exist.
*   **Release.** `gh release create "$GITHUB_REF_NAME" --verify-tag --title "$GITHUB_REF_NAME"` with the two binaries, `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` as assets, named as in the repository. No notes generation beyond a fixed line that points to `helper/install.md` "Rebuild and compare" (`--notes`).
*   **Actions.** `actions/checkout`, and `actions/upload-artifact` v7.0.2 (`cf430e030ddbb5b0abf93d22962f4752f3646cd9`, as `integration.yml`) and `actions/download-artifact` v8.0.2 (`9000827ccba6bdab643e8b6fd33ac0654aef8333`) for the hand-over between the jobs, each pinned by the commit sha of its newest release on the day of the change (rule 20), with the version in a comment.
*   **Not a gate file of `scripts/merge.sh`.** The gate list (`integration.yml`, `scripts/check-integration.sh`, `scripts/lib/git-env.sh`) stays as it is. The design marks the task **gate** because it adds a token with `contents: write`, so the checklist has `## Gate changes` naming `.github/workflows/release.yml`, and the task waits for the owner's acceptance line.
*   **`CONTRIBUTING.md`.** A new section "Releases": the owner makes a release. (1) Every release has a release task (HS2) first, which merges through the normal process. It always adds or updates the version line of `docs/install.md`: one line that names the release tag to check out, which the first release task adds. Only when `helper/SHA256SUMS` differs from `git show <last tag>:helper/SHA256SUMS` does it replace `helper/SHA256SUMS.previous` with the last release's lines. At the first release no earlier tag exists, and `.previous` stays empty. (2) The tag is a lightweight tag `vX.Y.Z` on a commit of `main`, pushed from a clean checkout of that commit, because the pre-push hook refuses any ref other than the checked-out `HEAD` and runs `scripts/check.sh`. (3) The workflow rebuilds, checks and publishes, and a failed check publishes nothing. When an upload fails and leaves a draft release, the owner deletes the draft with `gh release delete <tag>`, keeps the tag, and reruns the job. (4) Operators check a release with `helper/install.md` "Rebuild and compare".
*   **HS1, AN1, MS1.** No file of `crates/`, `Cargo.lock` or `rust-toolchain.toml` changes, so `helper/SHA256SUMS` stays. No assumption is settled. `MILESTONE` stays 0.

## Targets

- [x] `.github/workflows/release.yml` (Create): as "Decisions" says, with a header comment in the style of `integration.yml` (what it does, who triggers it, the write token in one job, the design task).
- [x] [CONTRIBUTING.md](../../../CONTRIBUTING.md) (Modify): the section "Releases" of "Decisions".
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): task 12 says `ubuntu-26.04`.
- [x] [AGENTS.md](../../../AGENTS.md) (Modify): one paragraph on `release.yml` in "Build and test": the trigger, the one job with `contents: write`, not a gate file of `scripts/merge.sh`, accepted by the owner.
- [x] [llms.txt](../../../llms.txt) (Modify): the line of `CONTRIBUTING.md` names how a release is made (diff review round 1).
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (Modify): one bullet for `.github/workflows/release.yml` in the workflow list of "1. Repository root (M0)".
- [x] The newest release of `actions/checkout` and its commit sha checked at the project's release page on the day of the change, and the rustup pin compared with `integration.yml`.
- [x] Writing audit (rule 18) of `CONTRIBUTING.md`: better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next, recorded under "## Writing audit".
- [x] Targeted checks while iterating: a YAML parse of `release.yml` (`python3 -c` with `yaml`, or `ruby -ryaml`), `actionlint` when it is installed, `shellcheck` on the `run:` scripts extracted to a temporary file, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   The `integration` run of the pull request: the change is heavy (`.github/workflows/` is not a light path), and it must stay green.
*   The `ci` run of the pull request: `scripts/check.sh` passes. The release workflow itself does not run on a pull request.
*   The first run of `.github/workflows/release.yml`: the first real release, or before it the fork rehearsal of `followups.md`. It checks the third [⏳ ACK] of "Unverified blind-spot risks".

## Unverified blind-spot risks

*   [✅ VERIFIED: refused] GitHub accepts an empty file as a release asset, since `helper/SHA256SUMS.previous` has no line before the first release that changes the helper. Exec checks GitHub's REST documentation for release assets and the `gh release create` source. If an empty asset is refused, the workflow uploads `.previous` only when it is non-empty, and `CONTRIBUTING.md` and the release notes say so. Exec: GitHub's REST documentation does not state it, and public reports say the upload of a zero-byte asset fails with `HTTP 400: Bad Content-Length` (softprops/action-gh-release issue 89, foundation50/classroom50 pull request 1131), and that `gh release create` then fails the whole command. The fallback applies: the workflow attaches `helper/SHA256SUMS.previous` only when it is non-empty, and the notes say when it is left out.
*   [✅ VERIFIED] The tag filter `v[0-9]+.[0-9]+.[0-9]+` matches `v1.2.3` and `v10.0.1` and not `v1.2` or `v1.2.3-rc1`, by GitHub's filter pattern cheat sheet. Exec quotes the documentation. GitHub's "Workflow syntax", "Filter pattern cheat sheet": "`+`: Matches one or more of the preceding character.", and the row `v[12].[0-9]+.[0-9]+`, "Matches all semantic versioning branches and tags with major version 1 or 2.", with the examples `v1.10.1` and `v2.0.0`. `.` is not among the special characters.
*   [⏳ ACK] The workflow cannot run before it is on `main` without pushing a version tag, and that publishes a release of the public repository. The first real release is its first run. Risk accepted: the `ci` job runs `helper-build --check` on `ubuntu-26.04` in every run, with rustup 1.29.3, and the toolchain comes from `rust-toolchain.toml` with either rustup pin, and a failure before `gh release create` publishes nothing.

## Pre-review exclusions

*   `release-check --tag` (CL6, added to the workflow by CL8 task 11).
*   The gateway, executor and command-line binaries in the release, and `docs/reproducible-builds.md`: [models_local_operation.md](../../designs/models_local_operation.md) defines them later.
*   Adding `release.yml` to the gate list of `scripts/merge.sh` or to AGENTS.md rule 8: the design does not ask for it.
*   Signed or annotated tags: the pre-push hook refuses a tag object that is not `HEAD`, and changing the hook is outside the task.
*   The HS2 rotation itself and the version line of `docs/install.md`: they belong to the release task of a version.

## Exec notes

*   `actions/checkout`: newest release v7.0.1 (2026-07-20), tag commit `3d3c42e5aac5ba805825da76410c181273ba90b1`, checked with `gh api repos/actions/checkout/releases/latest` on 2026-12-19. The same pin as `ci.yml` and `integration.yml`.
*   rustup: `RUSTUP_VERSION: 1.29.4` and its `RUSTUP_SHA256` copied from `integration.yml`.
*   The tagged-commit check reads `origin/main` from the checkout: `fetch-depth: 0` fetches every branch, so no second fetch with credentials is needed.
*   Targeted checks: `ruby -ryaml` parses `release.yml`. `actionlint` (with its `shellcheck` on the `run:` scripts) passes, apart from the label `ubuntu-26.04` that its label list does not know yet, as for `ci.yml`. `scripts/check_docs.py`: 0 problems.

## Writing audit

*   `CONTRIBUTING.md`, better-writing: class task (20 words). Three sentences over the limit or joined by a colon were split (the push from a clean checkout, the empty `.previous`, the leftover draft). No jargon change: every name is one the owner types.
*   `CONTRIBUTING.md`, no-ai-slop: detect first. One finding: the inverted "Only when they match does it publish the release" stages the point. Edited to "It publishes the release only when they match". No banned word, contrast or closer.
*   `CONTRIBUTING.md`, humanizer: no finding. The section is plain reference prose with numbered steps, and its repeated "It" openings carry the steps.
*   `CONTRIBUTING.md`, diff review round 1 (step 1 made unconditional, with the `.previous` move as a conditional bullet and a bullet for the first release): better-writing, the longest new sentence has 17 words, no change. no-ai-slop, detect: no finding. humanizer: no finding.

*   `CONTRIBUTING.md`, code-review fix of finding 1 (step 3 names the build job without a write token and the second job that compares again and holds it): better-writing, class task, the longest new sentence has 15 words, no change. no-ai-slop, detect: no finding. humanizer: no finding.

## Code-review fixes

*   Finding 1 (important): `.github/workflows/release.yml` split into job `build` (`contents: read`, the main check, rustup, `helper-build --check`, `actions/upload-artifact` v7.0.2 of both helpers) and job `publish` (`needs: build`, `contents: write`, no cargo, `actions/download-artifact` v8.0.2, `sha256sum --strict -c helper/SHA256SUMS`, then `gh release create`). AGENTS.md "Build and test", CONTRIBUTING.md "Releases" step 3, docs/designs/seawall.md and this checklist's "Decisions" say so. `actionlint`: only the known `ubuntu-26.04` label notice.
*   Finding 6 (nit): docs/designs/check_library.md task 12 says that `helper/SHA256SUMS.previous` is attached only when it is not empty, names the ancestor-of-`origin/main` check and the two jobs.
*   Findings 2 to 5: follow-ups in `followups.md`, as the triage says.

## Gate changes

The pull request adds this workflow, which the design marks **gate** (CL0 task 12). It changes no gate file of `scripts/merge.sh`. The builder never writes the acceptance line.

*   `.github/workflows/release.yml` (Create): a new workflow on version tags whose job `publish` has `permissions: contents: write` and publishes a GitHub release, after the job `build` with `contents: read`.

The owner's acceptance line goes here.

> **BLUF:** The change adds a workflow with a write token and rests on unverified GitHub behavior (an empty release asset, the tag filter) that cannot run before a real release, so a spec review comes before the build.

---

Spec review: required

## Handoff

*   Step done: diff-review.md last line set to "Final verdict: LGTM" (round 3 had only 2 P3, both in followups.md). "## Gate changes" ends with the placeholder line.
*   Head: the commit "docs: diff review verdict line (TEST-2366)". Last reviewed head: 99130e3c37f7419021f16839613642cfa1a4572d.
*   Next: the owner's acceptance line in "## Gate changes", then the merge.
*   Read: "## Gate changes", diff-review.md last line, code-review.md last line.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
