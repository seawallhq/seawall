# Spec review: TEST-2315

## Round 1

[P1] Change targets, the apt step, and Blind-spot risks: the plan installs no C linker, so the Rust steps of `scripts/check.sh` fail on `seawall`. Rust on `x86_64-unknown-linux-gnu` links through `cc`. `cargo test` links every test binary, and the build scripts of `serde` and `serde_json` in `Cargo.lock` are linked even under `cargo clippy`. GitHub's `actions-runner` image (actions/runner `images/Dockerfile`, base `dotnet/runtime-deps:8.0-noble`) installs `sudo lsb-release gpg-agent software-properties-common curl jq unzip libatomic1` and `git`, with no `gcc` and no `build-essential`. The first run would end with "linker `cc` not found" and `check.sh: FAIL clippy` or `FAIL test`, and no blind-spot line covers it. The same image is also unlikely to have `xz-utils`, which the shellcheck `.tar.xz` needs. Fix: make the apt step install what is missing from `gcc` (or `build-essential`), `xz-utils` and `libatomic1`. Check each one (`command -v cc`, `command -v xz`, `dpkg -s libatomic1`), and run `sudo apt-get update` first, because the image deletes `/var/lib/apt/lists`. Add `cc` to the blind-spot line on the runner image. State in the checklist that these are packages of the image's distribution, installed the same way as `libatomic1` and not version pins under rule 20, or get a coordinator decision on that. Otherwise the diff reviewer can raise them as unpinned tools.

[P1] Design of the workflow, `timeout-minutes`, and the last change target: the timeout is "set from the first measured run times 1.5", and the plan records it after the push. That run happens after the diff review. So the builder must change `ci.yml` after the last diff review, which rule 5 forbids and `scripts/merge.sh` refuses. No review slot exists for that change either: rule 16 allows only one fix-diff round, for code-review fixes. The first run also has no stated timeout, so it falls back to GitHub's default of 360 minutes. Fix: set a fixed `timeout-minutes` in this task, for example 45 for a cold Rust build with no cache, with a comment that gives the reason. Record the measured duration of the empirical run in the records only. Retune the value in a follow-up if the duration calls for it.

[P2] Blind-spot risks, network: the host list leaves out hosts that the job reaches. `index.crates.io` and `static.crates.io` serve the crates in `Cargo.lock` for the build. `raw.githubusercontent.com` serves the version manifests of `actions/setup-python` and `actions/setup-node`. `cargo deny check` fetches the RustSec advisory database from `github.com`. Add these hosts to the list.

[P2] Test plan: "every `uses:` names a 40-character commit sha, and every downloaded file has a SHA-256 check" gives no command. Add one, for example `grep -nE '^\s*(- )?uses:' .github/workflows/ci.yml | grep -vE '@[0-9a-f]{40}( |$)'`, which must print nothing. Also add a grep that pairs each `curl` download with a `sha256sum -c`.

[P3] Test plan, the empirical run: on `pull_request`, `actions/checkout` checks out the merge commit `refs/pull/<n>/merge`, so the log shows `check.sh: PASS <merge sha>`, not the head sha of the pull request. Say so in the test plan, or the run's PASS line can look wrong to the reviewer.

### Triage

*   [1] [P1] PROPOSE FIX: GitHub's `actions-runner` image has no C compiler, so `cargo clippy` and `cargo test` would fail with "linker `cc` not found", and `xz` for the shellcheck `.tar.xz` is not certain either. The apt step of the checklist now runs `sudo apt-get update` and installs `build-essential`, `xz-utils` and `libatomic1` when `command -v cc`, `command -v xz` or `dpkg -s libatomic1` shows one missing. `build-essential` brings `cc` and `libc6-dev`, which the link needs. The checklist states that these are packages of the image's distribution, installed like `libatomic1`, and not version pins under rule 20. The blind-spot line on the runner image now names `cc` and `xz` as installed by that step.
*   [2] [P1] PROPOSE FIX: a timeout set from the first measured run would change `ci.yml` after the last diff review, which rule 5 forbids. The checklist now sets `timeout-minutes: 45` in this task, with a comment that gives the reason: a cold Rust build with no cache. The empirical test records the measured duration in the records only, and a retune goes to a follow-up when the duration calls for it.
*   [3] [P2] PROPOSE FIX: the network blind-spot line now also names `index.crates.io` and `static.crates.io` for the crates in `Cargo.lock`, `raw.githubusercontent.com` for the version manifests of `actions/setup-node` and `actions/setup-python`, and `github.com` for the RustSec advisory database that `cargo deny check` fetches. Trivial and clearly right, so it is not in `followups.md`.
*   [4] [P2] PROPOSE FIX: the test plan now gives the commands: `grep -nE '^\s*(- )?uses:' .github/workflows/ci.yml | grep -vE '@[0-9a-f]{40}( |$)'` prints nothing, and the count of `curl` downloads equals the count of `sha256sum -c` checks in `ci.yml`. Trivial and clearly right, so it is not in `followups.md`.
*   [5] [P3] PROPOSE FIX: the test plan now says that on `pull_request` `actions/checkout` checks out the merge commit `refs/pull/<n>/merge`, so the run's log shows `check.sh: PASS <merge sha>`, not the head sha of the pull request. Trivial and clearly right, so it is not in `followups.md`.

Final verdict: findings 5

## Round 2

[✅ LGTM]

Versions checked on 2026-12-17: `actions/checkout` v7.0.1, `actions/setup-node` v7.2.0 and `actions/setup-python` v7.1.0 are the latest releases, and their tags resolve to the commits that the checklist names. rustup 1.29.3 (`release-stable.toml`), cargo-deny 0.22.3, gitleaks v8.30.1, shellcheck v0.12.0, jq 1.8.2, Node.js 26.15.0 (newest LTS line "Lithium"; the 27.0.0 builds are alphas) and Python 3.15.3 (newest stable build in `actions/python-versions`; 3.16.0 is an alpha) are the newest stable releases. The Rust toolchain pin is left alone. No version finding.

[P2] Change targets, the cargo-deny/gitleaks/shellcheck/jq item: "checked against the SHA-256 from that release's checksum file" does not hold for shellcheck. The v0.12.0 release has no checksum file: its assets are only the `.tar.gz`, `.tar.xz` and `.zip` archives. (cargo-deny has `.sha256` files, gitleaks has `gitleaks_8.30.1_checksums.txt` and jq has `sha256sum.txt`.) Without a stated source, the builder can only hash its own download, which trusts that download. Fix: for shellcheck, take the SHA-256 from the asset digest that GitHub publishes for the release (`gh api repos/koalaman/shellcheck/releases/tags/v0.12.0 --jq '.assets[] | select(.name=="shellcheck-v0.12.0.linux.x86_64.tar.gz") | .digest'`). Name that source in the checklist and in a comment next to the hash in `ci.yml`.

[P3] Change targets, the apt step and the shellcheck archive: shellcheck v0.12.0 also ships `shellcheck-v0.12.0.linux.x86_64.tar.gz`. If the job takes the `.tar.gz`, `xz-utils` is no longer needed. Then remove it from the apt step and from the runner-image blind-spot line, so the job depends on one fewer package.

[P3] Blind-spot risks, the runner image: `actions/python-versions` publishes Linux builds of 3.15.3 only for Ubuntu 22.04, 24.04 and 26.04, with no Debian build, so `actions/setup-python` fails on a Debian image. Say "an Ubuntu 22.04, 24.04 or 26.04 image" instead of "a Debian or Ubuntu image", so that a failure in the empirical run points at the right cause.

### Triage

*   [1] [P2] PROPOSE FIX: the shellcheck v0.12.0 release has no checksum file, so "the SHA-256 from that release's checksum file" gave no source for it. The checklist now names the source per tool: the checksum files of cargo-deny, gitleaks and jq, and for shellcheck the asset digest that GitHub publishes for the release, read with the `gh api` command of the finding. A comment next to the hash in `ci.yml` names that source. Trivial and clearly right, so it is not in `followups.md`.
*   [2] [P3] PROPOSE FIX: the checklist now takes `shellcheck-v0.12.0.linux.x86_64.tar.gz`, so the apt step no longer checks `xz` or installs `xz-utils`, and the runner-image blind-spot line no longer names `xz`. Trivial and clearly right, so it is not in `followups.md`.
*   [3] [P3] PROPOSE FIX: the runner-image blind-spot line now says "an Ubuntu 22.04, 24.04 or 26.04 image" and states that `actions/python-versions` has Linux builds of Python 3.15.3 only for those releases, so `actions/setup-python` fails on a Debian image. Trivial and clearly right, so it is not in `followups.md`.

Final verdict: LGTM
