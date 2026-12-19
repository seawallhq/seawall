# Code review: TEST-2366

The built-in `code-review` skill ran as `code-review medium 52`. The skill ran forked and returned no text: the Skill tool result held only a note that the skill ended without a final reply. The output below comes from the skill's instructions run again at level medium, on pull request #52 and its head `2d99faac758d5607eddb70e7815e5039a899f3e3`, by the agent of this step. The instructions were read from the forked run's prompt. That prompt was headed "high effort" although the skill was started at level medium, and it was followed as written. The instructions ask for the four finder angles inline, with no subagents, so this one agent ran them all. The output holds no local absolute path, so nothing in it is replaced.

```json
[
  {
    "file": ".github/workflows/release.yml",
    "line": 82,
    "summary": "Every build script and proc macro of the workspace's dependencies runs in the one job that holds the repository's only `contents: write` token. `cargo run --locked -p xtask -- helper-build --check` at line 82 builds xtask, `sha2` and every dependency of the helper inside job `release`, whose `permissions: contents: write` (line 41) covers all its steps. `GH_TOKEN` is set only in the publish step, but code in an earlier step of the same job can still read the job token from the runner's process memory. Fix: split the job into a `build` job with `contents: read` that uploads both binaries as an artifact, and a `publish` job with `needs: build` and `contents: write` that runs no cargo, checks the downloaded binaries with `sha256sum -c` against `helper/SHA256SUMS` and runs `gh release create`.",
    "failure_scenario": "A compromised dependency in `Cargo.lock` ships a `build.rs` that scrapes the runner's memory for the job token, as the tj-actions/changed-files compromise did. During a tag build it takes the `contents: write` token and replaces the helper asset of the release after `gh release create` uploads it, or pushes tags and branches. Operators then install a tampered helper as root.",
    "severity": "important",
    "category": "security"
  },
  {
    "file": "AGENTS.md",
    "line": 56,
    "summary": "The docs say a change to release.yml waits for the owner's acceptance in `## Gate changes`, but nothing checks it. AGENTS.md line 56 and the header of release.yml (lines 12 to 14) state the acceptance, while `scripts/merge.sh` checks only its three gate files (`gate_files` at line 162), so a later pull request that changes release.yml merges with no `Accepted by: owner` line. Fix: add `.github/workflows/release.yml` to `gate_files` of `scripts/merge.sh` and to rule 8, or say in both places that the acceptance is a convention that `scripts/merge.sh` does not enforce.",
    "failure_scenario": "A later task widens release.yml, for example to `permissions: write-all`, or changes the publish step. `scripts/merge.sh` sees no changed gate file, asks for no `Accepted by: owner` line and merges it, so the only workflow with a write token changes without the owner.",
    "severity": "nit"
  },
  {
    "file": ".github/workflows/release.yml",
    "line": 60,
    "summary": "Only a convention says that just the owner pushes a version tag. The job checks only that the tagged commit is an ancestor of `origin/main` (line 60), so anyone with push access, or a leaked token with write access, can tag any old commit of `main` and publish it as the newest release. Fix: add a repository tag ruleset that limits creating and moving `v*` tags to the owner, or fail the job unless `github.actor` is the owner, and say so in CONTRIBUTING.md, \"Releases\".",
    "failure_scenario": "A collaborator with write access pushes `v9.9.9` on an old commit of `main`. The ancestor check passes, the reproducible build matches that commit's `helper/SHA256SUMS`, and the workflow publishes an old helper as the latest release.",
    "severity": "nit",
    "category": "security"
  },
  {
    "file": ".github/workflows/release.yml",
    "line": 82,
    "summary": "The workflow publishes even when the HS2 release task was skipped. Nothing checks that `helper/SHA256SUMS.previous` holds the last release's lines after a helper change, or that docs/install.md names the tag being released. Fix: before publishing, when `git show <last tag>:helper/SHA256SUMS` differs from `helper/SHA256SUMS`, require `helper/SHA256SUMS.previous` to equal it, and require the version line of docs/install.md to name `$GITHUB_REF_NAME`.",
    "failure_scenario": "The helper changes between v0.2.0 and v0.3.0, and the owner tags v0.3.0 without the rotation task. v0.3.0 ships with an empty or stale `.previous`, so the gateway counts targets on the v0.2.0 helper as `Unknown` and refuses even reads, instead of `Previous`.",
    "severity": "nit"
  },
  {
    "file": ".github/workflows/release.yml",
    "line": 108,
    "summary": "The release can name a different commit than the one the job checked and built. The job checks out and checks `$GITHUB_SHA`, but `gh release create \"$GITHUB_REF_NAME\" --verify-tag` (line 108) only checks that the tag exists, so a tag moved by a force push during the run makes the release point to an unchecked commit while its assets come from the checked one. Fix: before `gh release create`, check that `git ls-remote origin \"refs/tags/$GITHUB_REF_NAME\"` still names `$GITHUB_SHA`, and fail otherwise.",
    "failure_scenario": "The owner pushes v0.3.0 on the wrong commit and force-pushes it to the right one while the first run builds. The first run publishes binaries of the first commit under a release whose tag and source archive are the second commit.",
    "severity": "nit"
  },
  {
    "file": "docs/designs/check_library.md",
    "line": 1011,
    "summary": "The design's task 12 still says the release always attaches `helper/SHA256SUMS.previous`, while the workflow leaves it out when it is empty, and the ancestor-of-main check is not named. The PR edits this same line for the runner image but leaves the rest. Fix: say in task 12 that `.previous` is attached only when it is not empty, and name the check that the tagged commit is on `main`.",
    "failure_scenario": "AGENTS.md rule 18: \"A task that changes behavior updates, in the same pull request, every document that describes it. These documents include the design document\". A reader of the design expects a `SHA256SUMS.previous` asset on every release, but the first releases have none.",
    "severity": "nit"
  }
]
```

## Triage

The findings are numbered [1] to [6] in the order of the output. Each was checked against the pull request head `2d99faac758d5607eddb70e7815e5039a899f3e3`. [1] is `important` and blocks. The others are `nit`.

*   [1] important, `.github/workflows/release.yml` line 82: fix. Confirmed: the job `release` has `permissions: contents: write` at line 41, at job level, so every step holds the token, and the step at line 82 runs `cargo run --locked -p xtask -- helper-build --check`, which compiles and runs the build scripts and proc macros of every dependency in `Cargo.lock`. `persist-credentials: false` and setting `GH_TOKEN` only in the publish step keep the token out of the environment and `.git/config`, but not out of the runner's memory. The design (docs/designs/check_library.md, task 12) asks for `contents: write` "in that job only", which a split keeps: the build job gets `contents: read` and uploads `target/helper/` as an artifact, and the publish job (`needs: build`, `contents: write`) checks out the repository, downloads the artifact, runs `sha256sum -c helper/SHA256SUMS` in the artifact folder and publishes, with no cargo step. The upload and download actions are pinned by the commit sha of their newest release (rule 20). The change stays within release.yml, AGENTS.md "Build and test" and CONTRIBUTING.md "Releases", step 3, and the owner's acceptance of the gate task covers it.

*   [2] nit, `AGENTS.md` line 56: follow-up. Confirmed: `gate_files` of `scripts/merge.sh` (line 162) lists only `integration.yml`, `scripts/check-integration.sh` and `scripts/lib/git-env.sh`, and AGENTS.md line 56 and the release.yml header say a change waits for the owner. The change states the gap openly ("It is not a gate file of `scripts/merge.sh`"), and the checklist's "Decisions" keeps the gate list as it is on purpose. Adding release.yml to the gate list changes `scripts/merge.sh` and rule 8, which is the owner's decision and not a trivial fix. Recorded in `followups.md`.

*   [3] nit, `.github/workflows/release.yml` line 60: follow-up. Confirmed: no step checks who pushed the tag. A tag ruleset is a repository setting that only the owner can make, outside the code of this task. Recorded in `followups.md`.

*   [4] nit, `.github/workflows/release.yml` line 82: follow-up. Confirmed: no step compares `helper/SHA256SUMS.previous` with the last tag, and `release-check --tag` of CL8 task 11 checks only `docs/security-review.md` (check_library.md line 1156), so no planned task covers it. The check needs the last tag and a new xtask or shell step, which is not trivial. Recorded in `followups.md`.

*   [5] nit, `.github/workflows/release.yml` line 108: follow-up. Confirmed: `--verify-tag` only checks that the tag exists. Only the owner pushes tags, and CONTRIBUTING.md says to push a tag once and keep it. Recorded in `followups.md`, next to [3], since a tag ruleset that blocks moving `v*` tags closes both.

*   [6] nit, `docs/designs/check_library.md` line 1011: fix. Confirmed: task 12 says the release goes out "with both binaries, `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`" with no exception for an empty `.previous`, while release.yml lines 98 to 104 leave it out. Trivial: add that `.previous` is attached only when it is not empty and name the ancestor-of-main check in the same line.

To fix: [1], [6]. Follow-ups: [2], [3], [4], [5]. Contested: none. No `important` finding is contested.

Blocking issues: none
