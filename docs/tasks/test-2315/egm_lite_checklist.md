# Checklist: M0-C CI workflow for build, unit tests and lint

Macro task: 01a283af-79ed-75db-8ed0-4facc1d3a35a
Task id: test-2315
Branch: task/test-2315
Review baseline: bf7a6c78ee6169fb1bcf8940075f0a6e805c6f48
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Detailed Implementation Plan", "Target Files to Create/Modify" > "1. Repository root (M0)", "Verification Plan"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Before you begin", "Build and test" (with "The integration check"), rule 3 (Records), rule 8 (Merging: the gate files), rule 9 (Pushing), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions)

## Goal

Add `.github/workflows/ci.yml`, which runs `scripts/check.sh` on every pull request on the owner's homelab runner scale set `seawall`. The job installs every tool that `scripts/check.sh` needs, each pinned, and then only calls the script. It is not the `integration` gate, and neither the workflow nor the job is named `integration`.

## Owner decision (2026-12-17, from the Macro task)

*   The job runs with `runs-on: seawall`, a scale set of Actions Runner Controller with Docker in a dind sidecar, which the owner registers for this repository outside it. GitHub-hosted runners do not start jobs for this account.
*   The runner image has none of the tools that `scripts/check.sh` needs. The job installs the pinned Rust toolchain, cargo-deny, gitleaks, shellcheck, Node.js, jq and python3, each pinned as rule 20 says.

## Checked on 2026-12-17

*   Newest stable releases: `actions/checkout` v7.0.1 (commit 3d3c42e5aac5ba805825da76410c181273ba90b1), `actions/setup-node` v7.2.0 (commit 8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce), `actions/setup-python` v7.1.0 (commit 6d4fd22b20465ccc0f7354476588e8df7c9ca0e0), rustup 1.29.3 (static.rust-lang.org `release-stable.toml`), cargo-deny 0.22.3, gitleaks v8.30.1, shellcheck v0.12.0, jq 1.8.2, Node.js 26.15.0 (newest LTS line, nodejs.org `index.json`), Python 3.15.3 (python.org, 2026-12-08).
*   The Rust toolchain stays 1.100.1 from `rust-toolchain.toml`. This task does not change the pin.
*   M0-A (TEST-2313) has merged to `main` (commit e30ef49). The review baseline is `origin/main`.
*   The owner's other repository runs its `integration` job on the scale set `ai-boostrap` with `actions/checkout` and `actions/setup-node` at the same commits. Its notes say the runner image is GitHub's `actions-runner` image with passwordless `sudo`, and that the Node build of `actions/setup-node` needs `libatomic1`, which that image lacks.
*   The repository is private, so only the owner and collaborators can open a pull request that runs on the homelab runner.

## Design of the workflow

*   Name `ci`, job `check`. Trigger: `pull_request` only. `permissions: contents: read`. A `concurrency` group per pull request cancels the older run when a new push comes.
*   `runs-on: seawall`, with `timeout-minutes: 45` and a comment that gives the reason: a cold Rust build with no cache. The value is fixed in this task, so `ci.yml` does not change after the last diff review (rule 5). A retune goes to a follow-up when the measured duration calls for it.
*   Actions are pinned by full commit sha with the release tag in a comment. Tools that have no action are downloaded from their release page by exact version into `${{ runner.temp }}`, checked against a SHA-256 that the workflow holds next to the version, and added to `GITHUB_PATH`. Nothing is written into the checkout, so `scripts/check.sh` sees a clean tree.
*   The last step runs `scripts/check.sh` into a log and fails unless the script exits 0 and its last line has no `-dirty` and no `tool-skips=`. A tool that failed to install then fails the job instead of passing as a tool skip.

## Change targets

- [x] `.github/workflows/ci.yml` (create), with these steps in order:
    *   `actions/checkout` at 3d3c42e5aac5ba805825da76410c181273ba90b1 (v7.0.1), `fetch-depth: 0` so the gitleaks step scans the history that `HEAD` reaches, `persist-credentials: false`.
    *   An apt step: when `command -v cc`, `dpkg -s libc6-dev` or `dpkg -s libatomic1` shows one missing, it runs `sudo apt-get update` (the image deletes `/var/lib/apt/lists`) and installs the missing ones of `build-essential` (`cc` and `libc6-dev` for the Rust link) and `libatomic1` (the Node build, as in the owner's other repository). These are packages of the image's distribution, not version pins under rule 20, as the target distributions are not.
    *   `actions/setup-node` at 8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce (v7.2.0) with `node-version: 26.15.0`.
    *   `actions/setup-python` at 6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 (v7.1.0) with `python-version: 3.15.3`.
    *   rustup-init 1.29.3 for `x86_64-unknown-linux-gnu` from `static.rust-lang.org/rustup/archive/1.29.3/`, checked against its SHA-256, run with `-y --no-modify-path --default-toolchain none`. Then `rustup toolchain install` in the checkout installs 1.100.1 with `rustfmt` and `clippy` from `rust-toolchain.toml`, and `~/.cargo/bin` goes on `GITHUB_PATH`.
    *   cargo-deny 0.22.3 (`x86_64-unknown-linux-musl` archive), gitleaks v8.30.1 (`linux_x64` archive), shellcheck v0.12.0 (`shellcheck-v0.12.0.linux.x86_64.tar.gz`, so no `xz` is needed) and jq 1.8.2 (`jq-linux-amd64`), each from its GitHub release, checked against a SHA-256 recorded in the workflow. For cargo-deny, gitleaks and jq the SHA-256 comes from the release's checksum file (`.sha256`, `gitleaks_8.30.1_checksums.txt`, `sha256sum.txt`). The shellcheck release has no checksum file, so its SHA-256 comes from the asset digest that GitHub publishes for the release (`gh api repos/koalaman/shellcheck/releases/tags/v0.12.0 --jq '.assets[] | select(.name=="shellcheck-v0.12.0.linux.x86_64.tar.gz") | .digest'`), and a comment next to the hash in `ci.yml` names that source.
    *   `scripts/check.sh` with the result check above.
    *   A comment at the top says what the workflow runs, why it runs on `seawall`, that it is not the `integration` gate and not a gate file (rule 8), and that every check also runs on a laptop.
- [x] [AGENTS.md](../../../AGENTS.md) "Build and test" (modify, acceptance criterion and rule 18): a paragraph on `.github/workflows/ci.yml`: it runs `scripts/check.sh` on every pull request on the runner scale set `seawall`, installs the pinned tools first, fails on a result with `-dirty` or `tool-skips=`, and is not the `integration` gate, so `scripts/merge.sh` does not wait for it.
- [x] [seawall.md](../../designs/seawall.md) "1. Repository root (M0)" (modify, rule 18): the `ci.yml` line says that it runs `scripts/check.sh` (build, unit tests and lint) on pull requests on the owner's homelab runner. The sentence on the range tests stays.
- [x] Run the targeted checks: `scripts/check_docs.py` for the Markdown, and a YAML parse of `ci.yml` (`python3 -c 'import yaml'` when PyYAML is installed, or `ruby -ryaml`).
- [x] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.
- [ ] Empirical test: after the push, the `ci` run of the pull request on `seawall` passes. Wait for it with `gh run watch <run id> --exit-status`. Record its run id and its measured duration here, in the records only.

## Test plan

*   `scripts/check_docs.py` passes for `AGENTS.md`, `docs/designs/seawall.md` and this folder.
*   `ci.yml` parses as YAML.
*   Every `uses:` names a 40-character commit sha: `grep -nE '^\s*(- )?uses:' .github/workflows/ci.yml | grep -vE '@[0-9a-f]{40}( |$)'` prints nothing.
*   Every downloaded file has a SHA-256 check: `grep -c 'curl ' .github/workflows/ci.yml` equals `grep -c 'sha256sum -c' .github/workflows/ci.yml`, and each `curl` step reads it.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.
*   The `ci` run on the pull request passes on `seawall`, and its log shows each pinned version and `check.sh: PASS <sha>` with no tool skips. On `pull_request`, `actions/checkout` checks out the merge commit `refs/pull/<n>/merge`, so that sha is the merge sha, not the head sha of the pull request.

## Blind-spot risks

*   [⏳ ACK] The scale set `seawall` exists and takes jobs of this repository. The owner registers it outside the repository. Evidence: the `ci` run of the pull request starts on it. When it stays queued, the builder escalates. Scheduled test: the empirical-test change target, which records the run id of the passing `ci` run on `seawall` as the evidence.
*   [⏳ ACK] The runner image of `seawall` is an Ubuntu 22.04, 24.04 or 26.04 image on `x86_64` with passwordless `sudo`, `apt-get`, `curl`, `git` and `tar`, as the `ai-boostrap` set's image is (`cc` is not in it, so the apt step installs it). `actions/python-versions` has Linux builds of Python 3.15.3 only for Ubuntu 22.04, 24.04 and 26.04, so `actions/setup-python` fails on a Debian image. Evidence: the `ci` run of the pull request. Scheduled test: the empirical-test change target, which records the run id of the passing `ci` run on `seawall` as the evidence.
*   [⏳ ACK] The network policy of `seawall` lets the runner reach `static.rust-lang.org`, `index.crates.io` and `static.crates.io` (the crates in `Cargo.lock`), `github.com` (releases and the RustSec advisory database that `cargo deny check` fetches), `objects.githubusercontent.com`, `raw.githubusercontent.com` (the version manifests of `actions/setup-node` and `actions/setup-python`), `nodejs.org` and the apt mirrors. Evidence: the `ci` run of the pull request. Scheduled test: the empirical-test change target, which records the run id of the passing `ci` run on `seawall` as the evidence.

## Pre-review exclusions

*   No `push` trigger on `main` and no cache: the Macro task asks for a run on pull requests, and the job keeps no state between runs.
*   No Renovate: the repository is private and has no Renovate. The fork guard came later, as a code-review fix.
*   `scripts/check.sh` does not change: the job only calls it.
*   The `integration` workflow, `scripts/check-integration.sh` and the range tests belong to a later task ("The integration check").

## Code-review fixes

*   Finding 1 of `code-review.md` (nit): the apt step of `ci.yml` also installs `libc6-dev` when `dpkg -s libc6-dev` shows it missing, so an image with `cc` and no C runtime files still links the Rust build.
*   Finding 2 of `code-review.md` (nit, security): the `check` job has `if: github.event.pull_request.head.repo.full_name == github.repository`, with a comment, so code from a fork never runs on `seawall`. [AGENTS.md](../../../AGENTS.md) "Build and test" says so (rule 18).

Spec review: required

## Handoff

*   Step done: triage of diff review Round 2 (fix-diff), Final verdict: LGTM. One P3 in `followups.md`.
*   Head: the commit "docs: triage diff review round 2 (fix-diff) of TEST-2315". Last reviewed head: 220e2108fc13fe5409dde4deb991172b2a7f26e1.
*   Next step: the code-review tail step (`Blocking issues: none` in `code-review.md`).
*   Files to read: this checklist, `code-review.md`, `diff-review.md`, `followups.md`.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
