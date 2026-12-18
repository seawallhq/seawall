# Checklist: M1-E M1 range test and pass condition

Macro task: 01a28990-3203-796e-a91d-2a245e01fc63
Task id: test-2341
Branch: task/test-2341
Review baseline: 2077e4c861173a272b34a9e74b1f110ecc14613e
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Milestones" (the M1 pass condition), "Test range", "Verification Plan" (the range tests), "Processes on the tool's machine" (the gateway's arguments, the gate of `scope_check` and `check`, the `check` states and reasons), "9. `range/` (M0)" and "1. Repository root (M0)" (the CI workflows)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" with "The integration check", rule 3 (Records), rule 8 (Merging: the gate files and `## Gate changes`), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: the pinned actions and tools of the new workflow)

## Goal

Script the M1 pass condition of the design as a range test, run it once on the owner's range and once in a new `integration` workflow on a GitHub-hosted Linux runner, and record both runs.

## Dependency

M1-D (TEST-2340, `seawall check` and `seawall status`) merged to `main` as 2077e4c, the review baseline, where the branch starts. No other dependency.

## Range access

The range host, the range user and the range folder come from the range settings file at run time. They never go into a tracked file, a commit message or a pull request: the records write `<range host>`, `<range user>`, `<range dir>` and "the range settings file". The read key and the scope file of a run are copied to a scratch folder outside the worktree and deleted after the run.

## How the test reaches each case

The range machines give no root login (TEST-2325), and the helper and the check files are built into the gateway. So the test makes each failure case with a gateway built from a changed scratch copy of the source, and never with a change on a machine or in the shipped code:

*   Finding and clean: the gateway of this commit, `seawall check` on the four targets of the run's scope file.
*   Wrong host key: the scope file is edited in place, with no restart, so that `debian-planted` pins the host key of `debian-clean`. `seawall check --target debian-planted` gives one entry with `check` null, state `refused` and reason `host_key_mismatch`.
*   Wrong helper checksum: a second gateway, built from a scratch copy of the tree whose `helper/seawall-helper` has one added comment line, so the checksum that it expects differs from the installed helper. `seawall check --target debian-clean` gives `refused` with `helper_checksum_mismatch`.
*   A failing helper command: `range/provision.sh` leaves the package `seawall-range-broken` in the `dpkg` state `half-installed` on `debian-clean`, and `inspect package_version` exits 1 for any state outside the installed and not-installed lists (helper/install.md, the `package_version` row). A third gateway, built from a scratch copy whose `checks-library/package-below-fixed.toml` names `seawall-range-broken`, runs `seawall check --target debian-clean`. The gate passes. The `package_version` file gives state `check_failed`, reason `read_failed`, and a result with `read_reason` `cannot_read`. The other three files stay `clean`. The checks crate accepts the changed file: in the range run of c214353, the gateway built from the changed copy started and gave the expected `helper-fails` result.
*   All three gateways write to one record folder, one after the other: each start takes the lock of the record folder, and each stops before the next starts. `seawall evidence export` copies the record, and `python3 scripts/verify_chain.py` on the copy exits 0.

## Change targets

- [x] `range/test-m1.sh` (create): the M1 range test. Usage `range/test-m1.sh <run folder>`, where the run folder holds the `scope.toml` and the `read_key` of a range run (`<dir>/run/` on the range host or the runner, or a scratch copy). `SEAWALL_RANGE_TARGET_HOST` (default `127.0.0.1`) replaces the `host` of each target in a scratch copy of the scope file, for a gateway in a container that reaches the tunnel as `host.docker.internal`. Linux only, `set -euo pipefail`, a scratch folder from `mktemp -d` that a trap deletes, and a trap that stops a running gateway. It builds `cargo build --release --locked -p gateway -p cli` and copies the two binaries out, then builds the two changed copies of "How the test reaches each case" with the same `CARGO_TARGET_DIR`, and copies the gateway binary out after each of the three builds, because each build overwrites `target/release/seawall-gatewayd`. Each gateway runs with `--socket`, `--record` and `--scope` in the scratch folder, a fixed `--installation`, `--read-key` of the run, and `--operators-group` and `--approvers-group` set to the primary group of the user that runs the test, so the test needs no new group and no root. The script waits for the socket with a bound of 30 seconds. It asserts each case with `seawall --json` and `python3` (no new tool): the full check gives 16 entries, `finding` for each of the four check ids on `debian-planted` and `ubuntu-planted` and `clean` on `debian-clean` and `ubuntu-clean`, each with a fingerprint, and exit 1. `seawall check --target debian-clean` with the gateway of this commit exits 0. Then the three failure cases, each with exit 1, the export and `verify_chain.py`. The exit codes are those of the header of crates/cli/src/main.rs: 0 when every result is `clean`, 1 for any other result (`finding`, `refused`, `check_failed`), 2 for a usage error. Each assertion prints one `ok <case>` or `FAIL <case>: <what differed>` line, the first failure stops the run, and the last line is `test-m1: PASS` or `test-m1: FAIL <case>`. The gateway accepts one group for both roles: `in_group` in crates/gateway/src/main.rs matches the primary group or the member list for each role separately, and the range run of c214353 passed with one group.
- [x] [range/provision.sh](../../../range/provision.sh) (modify): on `debian-clean` only, after the package installs and `systemctl try-reload-or-restart ssh` and right before "Step 3, last: the helper", it adds a `dpkg` status entry for the package `seawall-range-broken` with `Status: install ok half-installed`, the fixture of the failing helper case. The helper install stays the last command, so a `helper_checksum` answer in step 5 of range/up.sh still means that every step before it, the entry included, is done. The exec step checks this order. No shipped check file names that package, so the full check of `debian-clean` stays `clean`. range/README.md says what the entry is for.
- [x] [range/up.sh](../../../range/up.sh#L30-L31) (modify): `SEAWALL_RANGE_OVMF_CODE` and `SEAWALL_RANGE_OVMF_VARS` override the firmware paths, with the RHEL paths of today as the defaults, because Ubuntu's `ovmf` package installs them elsewhere. Verified by CI run 50355868220 ("## CI run"): the `ovmf` package 2025.11-3ubuntu7.4 on the `ubuntu-26.04` runner installs `/usr/share/OVMF/OVMF_CODE_4M.fd` and `/usr/share/OVMF/OVMF_VARS_4M.fd`, the paths of the workflow.
- [x] `scripts/check-integration.sh` (create, gate file): `scripts/check-integration.sh <base sha>`. Step 1 lists the changed files from `git merge-base <base> HEAD` to `HEAD`. When every changed file is on a light path (any `*.md` file, `docs/` and `.claude/`), it prints `check-integration.sh: PASS light` and exits 0. A missing base, an all-zero base (a new branch) or a failed `git` counts as heavy. Step 2 runs the range: `range/up.sh`, `range/test-m1.sh <dir>/run` and `range/down.sh` from a trap after `up.sh` succeeded or was interrupted (an existing `<dir>/run/` fails first with `check-integration.sh: FAIL setup`, and a failed `up.sh` cleans up its own machines), with `SEAWALL_RANGE_DIR` from the environment. On a failure it prints the last 50 lines of each console log under `<dir>/logs/`, after the trap's `range/down.sh` has run: down.sh empties `<dir>/logs/` and copies in the logs of this run, so the output never shows the logs of an earlier run. When down.sh fails, it prints the console logs under `<dir>/run/` instead. It sources `scripts/lib/git-env.sh` and calls `clear_git_repo_env` before its first `git` command. The last line is `check-integration.sh: PASS range` or `check-integration.sh: FAIL <step>`.
- [x] `scripts/tests/test_check_integration.sh` (create): step 1 in a temporary repository with stub `range/up.sh`, `range/test-m1.sh` and `range/down.sh` that record their calls: a Markdown-only change is light and calls no stub, a change under `docs/` or `.claude/` is light, a change of a `.rs`, `.sh` or `.yml` file is heavy and calls the three stubs in order, an all-zero base and an unknown base are heavy, a failing `test-m1.sh` still calls `down.sh` and gives `FAIL`. It sources `scripts/lib/git-env.sh` and calls `clear_git_repo_env` before its first `git` command, as `scripts/tests/test_merge_gate.sh` does, because step 9 of `scripts/check.sh` also runs inside the pre-push hook (AGENTS.md "Lessons from earlier repositories"). One case runs the light and heavy cases with `GIT_DIR` set to another repository and still gets the expected result. It runs in step 9 of `scripts/check.sh`.
- [x] `.github/workflows/integration.yml` (create, gate file): workflow `integration`, job `integration`, on `pull_request`, `merge_group` and `push` to `main`, `permissions: contents: read`, no secrets, on the GitHub-hosted runner `ubuntu-26.04`, never self-hosted. Concurrency per pull request or ref, with `cancel-in-progress` only for `pull_request`, so a started run on `main` finishes. `timeout-minutes: 60`. Steps: checkout at the pin of ci.yml with `fetch-depth: 0` and no persisted credentials, the Rust toolchain of `rust-toolchain.toml` through rustup `1.29.4`, the newest stable release on 2026-12-18, pinned as `RUSTUP_VERSION: 1.29.4` with `RUSTUP_SHA256: dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13` in the download step of ci.yml (the exec step checks the newest release again on the day it writes the file), the system packages `qemu-system-x86`, `qemu-utils`, `ovmf`, `dosfstools` and `mtools`, and the udev rule `KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"` with `udevadm control --reload-rules` and `udevadm trigger --name-match=kvm`, the job `env` `SEAWALL_RANGE_OVMF_CODE` and `SEAWALL_RANGE_OVMF_VARS` with the Ubuntu `ovmf` paths (`/usr/share/OVMF/OVMF_CODE_4M.fd` and `/usr/share/OVMF/OVMF_VARS_4M.fd`, or the names that `dpkg -L ovmf` lists on the runner), then only `scripts/check-integration.sh` with the base of the event (`pull_request.base.sha`, `merge_group.base_sha`, `before`) and `SEAWALL_RANGE_DIR=$RUNNER_TEMP/seawall-range`. The job fails unless the last line is a PASS line. The header comment says that CI never reaches the owner's homelab. Verified by CI run 50355868220 ("## CI run"): the `ubuntu-26.04` runner of this repository exposes `/dev/kvm`, which reads `crw-rw-rw- 1 root kvm` after the udev rule, and the range ran on it.
- [x] [AGENTS.md](../../../AGENTS.md) (modify, rule 18): "The integration check" describes the workflow, `scripts/check-integration.sh`, its two steps, the light paths and the udev rule, and drops "no `integration` workflow yet" and the bullet that every pull request counts as light. The gate files and the rule that `scripts/merge.sh` requires a passing run on the head stay.
- [x] [range/README.md](../../../range/README.md) (modify, rule 18): the firmware line of "The range host" names the two new variables, the variables table gets them, and a new section "The M1 range test" says how to run `range/test-m1.sh` on the range host or through the tunnel, what each case does, and its last line.
- [x] [scripts/README.md](../../../scripts/README.md) (modify, rule 18): a row for `check-integration.sh` (a gate file), and the closing paragraph names `.github/workflows/integration.yml`.
- [ ] (the package list is in. The versions wait for the CI run.) [docs/dependencies.md](../../dependencies.md) (modify, rule 18): "Tools on the range host" adds the Ubuntu packages of the CI runner with the versions that the CI run used.
- [x] [README.md](../../../README.md) (modify, rule 18): "State of the project" says that the range test checks the M1 pass condition on the range, in CI and on the owner's range.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "9. `range/` (M0)" gets a `range/test-m1.sh` bullet (M1). "Test range" says that the `integration` workflow and its udev rule exist. "1. Repository root (M0)" gets the `integration` workflow and `scripts/check-integration.sh` when it lists the CI files. No other section changes.
- [x] Range run on the owner's range, with the results under "## Range run" in this checklist: copy `range/` and `helper/` to `<range dir>` on `<range host>`, `range/up.sh` there, the tunnel of range/README.md "Reach the machines", the run's `scope.toml` and `read_key` copied to a scratch folder outside the worktree, then `range/test-m1.sh <scratch>` with `SEAWALL_RANGE_TARGET_HOST=host.docker.internal` in a `rust:1.100.1` container on the build machine, as TEST-2325 ran its gateway, with the worktree mounted read-only and `CARGO_TARGET_DIR` outside it. `range/down.sh` and the deletion of the scratch copies always follow. The section records the date, the commit, the image builds, the helper checksum and each `ok` line, and no host, user, folder or key.
- [x] CI run: one passing `integration` run on a commit of this branch, with its run id and its duration next to the `timeout-minutes: 60` of the job under "## CI run" in this checklist. The workflow runs only on `pull_request`, `merge_group` and `push` to `main`, so the first run comes after the runner opens the pull request, after the diff review. That run settles the two `[⚠️ UNVERIFIED]` items. When it fails and the fix changes a file outside the records folder, a new diff-review round runs (rule 5) before "## CI run" is filled in.
- [x] Section "## Gate changes" of this checklist names `.github/workflows/integration.yml` and `scripts/check-integration.sh`. The builder never writes its `Accepted by:` line: the owner does.
- [x] Section "## Writing audit" of this checklist: `range/README.md`, `scripts/README.md`, `docs/dependencies.md` and `README.md` are user-facing, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill.
- [x] Run `shellcheck` on the new and changed shell files, `bash scripts/tests/test_check_integration.sh`, `scripts/check_docs.py` and a YAML parse of the workflow, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `bash scripts/tests/test_check_integration.sh`: the light and heavy cases of step 1 and the order of the stubs in step 2, also after a failure.
*   `range/test-m1.sh` on the owner's range: every case prints `ok`, the last line is `test-m1: PASS`, and `range/down.sh` exits 0.
*   The `integration` run of this branch: `check-integration.sh: PASS range`.
*   `scripts/check.sh`: no crate changes, so the Rust steps pass as on `main`, and the new shell test runs in step 9.

## Pre-review exclusions

*   No change to the shipped code: the gateway, the command line, the helper and the check files stay as they are on `main`. The failure cases use gateways built from scratch copies, which the test deletes.
*   No image cache in CI: each run downloads the two images, about 1 GB, and checks their SHA-256. A cache is a later change, if the run time needs it.
*   The M2 pass condition and the CUJ runs of the Verification Plan are later tasks.
*   No `status` assertion: the pass condition names `check`, and the record of the run holds every line that `seawall status` reads.

Spec review: required

## Known risks

*   Spec review round 2 [1] and [2] (P1, the order of the `seawall-range-broken` entry in range/provision.sh, and the `GIT_*` variables in `scripts/tests/test_check_integration.sh` and `scripts/check-integration.sh`): both were fixed in this checklist after the last spec round (rule 14) and had no further spec review. The diff review checks them against the code: the helper install stays the last command of provision.sh, and the test passes with `GIT_DIR` set to another repository.

## Changes found by the exec step

*   [range/up.sh](../../../range/up.sh): the cloud-config of every machine gets `users: []`. The first range run gave `finding` for `default-account-unlocked` on `debian-clean`: the images create the default account `debian` or `ubuntu`, which is on the list of that check file and reads `unlocked` (password-locked, not expired, since TEST-2342). With no default account, the clean machines read `absent`. range/README.md, "How a machine is provisioned", says so.
*   [range/test-m1.sh](../../../range/test-m1.sh): the scratch copies of the tree are unpacked with `tar -m`. With the shared build folder and the original modification times, Cargo took the copies as built, because the dep-info of `include_bytes!` names the absolute path of the first tree, and the changed gateways were the gateway of this tree. The test also fails the `build` case when a changed gateway is the same binary as the first.
*   [scripts/check-integration.sh](../../../scripts/check-integration.sh): it removes `<dir>/logs/` before `range/up.sh`, so that a failure of `up.sh` before its first machine never prints the logs of an earlier run.

## Range run

*   Date 2026-12-18, commit c2143532165e9072076360a51860abc64edf807c, on the owner's range host from the range settings file. Images: Debian 13 build 20261209-2687, Ubuntu 24.04 build 20261213. Helper checksum 9184af4188e9d646ef4a3af30dcad9bece498b10bef7ceed75e92ce3696aaef5.
*   `range/up.sh` (`range/` and `helper/` of the commit, copied to `<range dir>`): all four machines ready in 36 seconds.
*   The tunnel of range/README.md "Reach the machines" ran on the build machine. The run's `scope.toml` and `read_key` went to a scratch folder outside the worktree.
*   `range/test-m1.sh` ran in a `rust:1.100.1` container (`rust@sha256:197e079cca950a0a98a9f397bc58ba4a2f5880904437a92cd43c02bf42245401`, `aarch64` Linux, Docker 29.10.2) with the worktree mounted read-only, `CARGO_TARGET_DIR` outside it and `SEAWALL_RANGE_TARGET_HOST=host.docker.internal`, in 30 seconds. Its output: `ok build`, `ok full-check`, `ok clean-target`, `ok host-key`, `ok helper-checksum`, `ok helper-fails`, `ok verify-chain`, `test-m1: PASS`.
*   An earlier run on bdce60e stopped at `FAIL full-check: debian-clean default-account-unlocked is finding, not clean`, the cause of the `users: []` change above.
*   `range/down.sh` exited 0 after each run. The tunnel stopped, and the scratch copies of the key and the scope file and the copy of `range/` and `helper/` on the range host were deleted.

## CI run

*   Run 50355868220 of the `integration` workflow, event `pull_request`, on aa42f8d0e83d65265e298409edb368fe4cd8bede, on the GitHub-hosted runner `ubuntu-26.04`: conclusion `success`.
*   Duration: 2 min 48 s for the run (2026-12-18T18:01:47Z to 18:04:35Z), 2 min 38 s for the job `integration`, against `timeout-minutes: 60`.
*   `scripts/check-integration.sh` took the heavy path (`check-integration.sh: heavy: .github/workflows/integration.yml`), and `range/test-m1.sh` ended with `test-m1: PASS`. Result line: `check-integration.sh: PASS range`
*   Package versions from `dpkg-query -W` in the run: `qemu-system-x86` 1:10.2.1+ds-1ubuntu3.4, `qemu-utils` 1:10.2.1+ds-1ubuntu3.4, `ovmf` 2025.11-3ubuntu7.4, `dosfstools` 4.2-1.2build1, `mtools` 4.0.49-1. Rust: `rustc 1.100.1`.
*   The firmware: the "Install system packages" step found `/usr/share/OVMF/OVMF_CODE_4M.fd` and `/usr/share/OVMF/OVMF_VARS_4M.fd` readable and printed no `::error::` line, and `range/up.sh` started the four machines with them.
*   `/dev/kvm`: the "Enable KVM" step printed `crw-rw-rw- 1 root kvm 10, 232 Dec 18 18:02 /dev/kvm` after the udev rule, and the range ran under the job's user.

## Gate changes

*   `.github/workflows/integration.yml` (new)
*   `scripts/check-integration.sh` (new)

Accepted by: owner

## Writing audit

*   range/README.md
    *   better-writing: a sentence of 24 words ("Each gateway runs with both roles ... one record") split in two. A table cell of about 30 words (`full-check`) split into three sentences. "..., so set `SEAWALL_RANGE_TARGET_HOST` there" became a condition before the command. check_docs found a banned modal in the `users: []` line, which became "is".
    *   no-ai-slop: detect found no pattern in the new text. No change.
    *   humanizer: no finding. No change.
*   scripts/README.md
    *   better-writing: the `check-integration.sh` cell had a colon fragment and an "otherwise" chain. It became three short sentences.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.
*   docs/dependencies.md
    *   better-writing: no finding (one sentence of 22 words).
    *   no-ai-slop: no finding.
    *   humanizer: no finding.
*   README.md
    *   better-writing: "heavy change" is a term of AGENTS.md that a reader of the README does not know. It became "each change that touches more than the documentation", and the two facts became two sentences.
    *   no-ai-slop: no finding.
    *   humanizer: no finding.

## Code-review fixes

*   Finding 1 (renames hide the source path): `scripts/check-integration.sh` step 1 runs `git diff --no-renames --name-only`. `scripts/tests/test_check_integration.sh` adds two cases: a rename of a heavy file to `docs/` and to `*.md`. Both fail without the fix and pass with it.
*   Finding 2 (a failed `up.sh` stops another live range): `scripts/check-integration.sh` prints `FAIL setup` and exits before the trap and the `rm -rf` of the logs when `<dir>/run` exists, and `finish` skips `down.sh` when `failed=up`. The test now expects `up ;` alone for a failed `up.sh`, and adds a case where an existing `<dir>/run/` calls no stub and stays unchanged.
*   AGENTS.md "The integration check" describes both changes. Both files changed are gate files (rule 8): the owner's approval covers them with the rest of the change.

## Handoff

*   Step done: "## CI run" filled in from the passing run 50355868220 on aa42f8d. Both unverified items are verified. The owner's line in "## Gate changes" is committed.
*   Head: the commit that adds this handoff. Reviewed head: 3963af2e8dc4e20c26608982f573ccbaaa17ea42.
*   Open: the docs/dependencies.md item. The package versions are in "## CI run", and adding them to docs/dependencies.md changes a file outside the records folder, so it needs a new diff-review round (rule 5).
*   Next step: the coordinator decides the docs/dependencies.md item, then the merge.
*   Files to read: this checklist ("## CI run"), followups.md.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
