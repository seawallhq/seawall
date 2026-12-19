# Checklist: aarch64 tests in the integration job (CL0 task 9)

Macro task: 01a28b86-d7f6-702d-aba9-fef1db577961
Task id: test-2363
Branch: task/test-2363
Review baseline: cfe74a978d5144acfc1f8eeffecc33b7393c49cb
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (the gate mark, HS1, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined", "CL0 Rust helper" ("Pass when": the aarch64 tests under `qemu-aarch64` in the `integration` job, "Start check", "Interfaces": "The aarch64 test", "Tasks." task 9, and tasks 10 and 11 for what this task leaves to them), "The Rust helper" ("Reproducible builds"), "Testing" ("In the `integration` job, before the range"), "Open Questions" (O3, A7), [check-library-answers.md](../../check-library-answers.md) "A7"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 9 runs `scripts/tests/test_check_integration.sh`), "The integration check" (the job's packages and step 2 of the script, which this task changes), rule 3 (Records), rule 8 (Merging: the gate files and `## Gate changes`, whose acceptance line only the owner writes), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-H, TEST-2362, CL0 task 8, is on `main` at cfe74a9), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit of `scripts/README.md` and `crates/xtask/README.md`), rule 20 (Newest versions: the task adds no pinned dependency, `qemu-user` and `qemu-user-binfmt` are packages of the runner's distribution, as the other packages of the job), "Lessons from earlier repositories" (the test clears `GIT_*` and starts no virtual machine)

## Goal

Run the tests of the Rust helper for `aarch64-unknown-linux-musl` under `qemu-aarch64` in the `integration` job, as CL0 task 9 of the design gives it. `.github/workflows/integration.yml` installs `qemu-user` and `qemu-user-binfmt`. `scripts/check-integration.sh` runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` for a heavy change, after the light/heavy decision and before `range/up.sh`, and fails with `check-integration.sh: FAIL aarch64`. `scripts/tests/test_check_integration.sh` stubs `cargo` and expects the call and the label. The helper, `xtask` and the range do not change.

## Dependency

M3-H (TEST-2362, CL0 task 8) merged as cfe74a9, the review baseline. `xtask helper-test` exists since CL0 task 7 (80ff5fd). The branch starts at cfe74a9 with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **Where the step runs.** In `scripts/check-integration.sh`, step 2 starts with the two setup checks as today (`SEAWALL_RANGE_DIR` set, `<dir>/run/` absent). Then, before the `finish` trap, the removal of `<dir>/logs` and `<dir>/m2-record`, and `range/up.sh`, it runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` from the repository root. A setup failure so costs no build, and a failed test starts no range and touches nothing in `<dir>`. On a non-zero exit, the script prints `check-integration.sh: FAIL aarch64` and exits 1, with no call of `range/down.sh`, because no range was started. A light change runs no test. The last line on success stays `check-integration.sh: PASS range`, so the workflow's check of the last line does not change.
*   **The workflow.** The step "Install system packages" adds `qemu-user` and `qemu-user-binfmt` to `apt-get install` and to the `dpkg-query -W` list. It then checks that `/proc/sys/fs/binfmt_misc/qemu-aarch64` exists and that its first line is `enabled`, prints the entry with `cat` next to the `dpkg-query` lines, and fails with an `::error::` line when the entry is missing or disabled, because `crates/helper/tests/binary.rs` starts the aarch64 binary as a child process, and only the binfmt entry runs it through `qemu-aarch64` (A7). The toolchain step already installs both musl targets from `rust-toolchain.toml`. The header comment and the comment of `timeout-minutes` name the aarch64 tests. The comment above `rustup toolchain install` says "Installs the channel, components and targets of rust-toolchain.toml.", which closes the TEST-2361 follow-up for this file. `timeout-minutes` stays 60 unless the pull request's run shows otherwise.
*   **The test.** `scripts/tests/test_check_integration.sh` writes a stub `cargo` into `$tmp/bin`, which records `cargo $*` in the calls file and fails when `STUB_FAIL=cargo`, and `expect` puts `$tmp/bin` first on `PATH`. Every heavy case expects the `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` call before `up`. The stub also records `$PWD`, and the heavy cases check that the call runs from the repository root. A new case: a failing `helper-test` gives `check-integration.sh: FAIL aarch64`, exit 1, and no range stub call, and `$tmp/range-dir/m2-record` and `$tmp/range-dir/logs`, created before the run, still exist after it. The light cases and the existing `<dir>/run/` case expect no `cargo` call. The header comment says so.
*   **Documents (DOC1).** AGENTS.md "The integration check": the job installs `qemu-user` and `qemu-user-binfmt`, and step 2 first runs the aarch64 helper tests and fails as `aarch64`. `scripts/README.md`: the `check-integration.sh` row names the aarch64 tests. `crates/xtask/README.md`: the stale opening "Nothing calls `xtask` yet" says who calls it now (`scripts/check.sh` and `range/up.sh` call `helper-build`, `scripts/check-integration.sh` calls `helper-test`). `docs/designs/check_library.md` "Interfaces", "The aarch64 test": the failure line is `check-integration.sh: FAIL aarch64`, the script's own form, not `check-integration: FAIL aarch64`. The header comment of `scripts/check-integration.sh` describes the new step and label.
*   **HS1.** The task changes no file of `crates/protocol`, `crates/helper`, `crates/xtask`, `Cargo.lock` or `rust-toolchain.toml`, so `helper/SHA256SUMS` does not change. **AN1.** A7 is answered in [check-library-answers.md](../../check-library-answers.md) since task 1. The evidence of the real helper's tests in the `integration` job is CL0 task 11's, so the answers document does not change here. **MS1.** `MILESTONE` stays 0.
*   **Out of scope.** `seawall-range-test` and its step in `scripts/check-integration.sh` (task 10). The milestone's evidence (task 11). The release workflow (task 12). An x86_64 `helper-test` in the job, which the design does not ask for.

## Targets

- [x] [scripts/check-integration.sh](../../../scripts/check-integration.sh) (Modify, gate file): the `helper-test` step and the label `aarch64`, as the decision says, and the header comment.
- [x] [.github/workflows/integration.yml](../../../.github/workflows/integration.yml) (Modify, gate file): `qemu-user` and `qemu-user-binfmt`, the binfmt check (`enabled`, the entry in the log), the comments, among them the toolchain comment ("channel, components and targets").
- [x] [scripts/tests/test_check_integration.sh](../../../scripts/tests/test_check_integration.sh) (Modify): the stub `cargo`, the call and its `$PWD` in every heavy case, the `FAIL aarch64` case with its check that `m2-record` and `logs` survive, the header comment.
- [x] [AGENTS.md](../../../AGENTS.md) (Modify): "The integration check", as "Documents" says.
- [x] [scripts/README.md](../../../scripts/README.md) (Modify): the `check-integration.sh` row.
- [x] [crates/xtask/README.md](../../../crates/xtask/README.md) (Modify): the opening paragraph names its callers.
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): the failure line of "The aarch64 test".
- [x] Writing audit (rule 18) of `scripts/README.md` and `crates/xtask/README.md`: better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one runs, recorded under "## Writing audit", one record per document and skill.
- [x] Targeted checks while iterating: `shellcheck` on the two changed shell files, `bash scripts/tests/test_check_integration.sh`, a YAML parse of `integration.yml`, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   `bash scripts/tests/test_check_integration.sh` passes every case, the new `FAIL aarch64` case included, on macOS and in the `ci` job.
*   The `integration` run of the pull request, which is heavy: the log shows the `dpkg-query` lines of `qemu-user` and `qemu-user-binfmt`, the binfmt check passes, `helper-test` runs `refused_input.rs`, `binary.rs` and `dependencies.rs` for `aarch64-unknown-linux-musl` with exit 0, then the range runs as before, and the last line is `check-integration.sh: PASS range`. The job's time is noted in the triage.

## Unverified blind-spot risks

*   [⚠️ UNVERIFIED] Every helper test passes under `qemu-aarch64` on `ubuntu-26.04` as the runner's normal user: the accepted cases of `binary.rs` (read-only and write, which as a normal user must exit with a code other than 64) and `dependencies.rs`, which starts `cargo metadata`, a native x86_64 program, from the emulated test. A7's trial ran a one-test crate only. Verified by the `integration` run of the pull request.
*   [⚠️ UNVERIFIED] The aarch64 test build with the `helper` profile (`lto = true`, `codegen-units = 1`) plus the range keeps the job within `timeout-minutes: 60`. Verified by the `integration` run of the pull request.

## Pre-review exclusions

*   The A7 text of `docs/check-library-answers.md` that names CL0 task 11 for the test of the real helper in the job: task 11 records that evidence.
*   The TEST-2361 follow-ups on the workflow comments other than those this task touches. The toolchain comment of `.github/workflows/ci.yml` stays a follow-up ([followups.md](followups.md)), because this task does not change `ci.yml`.

## Writing audit

*   `scripts/README.md`, better-writing: the new text of the `check-integration.sh` row was one sentence of 33 words, over the 22-word limit of a concept. Split into three sentences: the aarch64 tests first, the `FAIL aarch64` last line, then the range tests.
*   `scripts/README.md`, no-ai-slop: detect mode found no pattern in the changed row. No edit.
*   `scripts/README.md`, humanizer: no pattern found. No edit.
*   `crates/xtask/README.md`, better-writing: the new paragraph on the callers keeps each sentence under 22 words, in the simple present. No edit.
*   `crates/xtask/README.md`, no-ai-slop: detect mode found no pattern in the changed paragraph. No edit.
*   `crates/xtask/README.md`, humanizer: no pattern found. No edit.

## Contested findings

*   Code review [1] [important]: the extra aarch64 step risks pushing the `integration` job past `timeout-minutes: 60`. Contested: on run 50454114045 (head b014467, heavy, `check-integration.sh: PASS range`) the aarch64 step took 28 seconds in a job of 6.5 minutes, so the job uses about a tenth of its limit. A higher limit only hides a hung range for longer.
    Accepted by: coordinator
*   Code review [2] [important]: the binfmt check in "Install system packages" runs before the light/heavy decision, so a broken runner fails docs-only runs too. Contested: on `ubuntu-26.04` the entry is `enabled` and the check passes (run 50454114045). The check follows the existing fail-early design of that step, which already fails light runs on a missing OVMF firmware file, and a runner without the entry fails every heavy run anyway.
    Accepted by: coordinator

## Coordinator decisions

*   Code review of pull request #51: the coordinator accepts both contests, [1] and [2], on the evidence of their triage in [code-review.md](code-review.md) (run 50454114045: the aarch64 step took 28 seconds in a 6.5-minute job, and the binfmt check follows the fail-early design of "Install system packages"). Neither finding gets a fix, and `code-review.md` ends with `Blocking issues: none`.
    Accepted by: coordinator

## Gate changes

The pull request changes these gate files.

*   `scripts/check-integration.sh`: step 2 runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` after the setup checks and before `range/up.sh`, and fails as `aarch64`.
*   `.github/workflows/integration.yml`: installs `qemu-user` and `qemu-user-binfmt` and checks that the `qemu-aarch64` binfmt entry exists and is `enabled`.

The owner's acceptance line goes here.

Spec review: required

## Handoff

*   Step done: coordinator decision on the code review: both contests accepted, code-review.md ends with `Blocking issues: none`.
*   Head: the commit "docs: coordinator decision on the code review of TEST-2363".
*   Next: the owner's acceptance line under "## Gate changes", then the merge.
*   Read: this checklist, code-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
