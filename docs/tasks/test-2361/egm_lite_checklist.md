# Checklist: `xtask` (CL0 task 7)

Macro task: 01a28b86-d5a4-76b4-9b03-12db1bdd907f
Task id: test-2361
Branch: task/test-2361
Review baseline: 9add0dd5d305c6f453828f582bb0c1d9bc2082f8
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, HS2, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined", "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": "macOS and A6" and "The aarch64 test", "Tasks." task 7, and task 8 for what this task leaves to it), "The Rust helper" ("Reproducible builds", "`helper/SHA256SUMS`", "Rebuild and compare"), "Threat model" (the last paragraph), "Testing" (the `helper-build --check` line and "In the `integration` job, before the range"), [check-library-answers.md](../../check-library-answers.md) "A6" and "A7"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Before you begin" (the toolchain line, where task 8 adds the musl targets), "Build and test" (steps 1 to 4 on the new crate, and the change is heavy for the integration check), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-F, TEST-2360, CL0 task 6, is on `main` at 9add0dd), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: `sha2` 0.11.3, the newest release on 2026-12-19)

## Goal

Add the Rust build tool `crates/xtask` (package `xtask`, `publish = false`), as CL0 task 7 of the design gives it. `cargo run --locked -p xtask -- helper-build [--target <triple>] [--check]` builds the static helper `seawall-helper` for the two musl targets with the flags of "Reproducible builds", copies the outputs to `target/helper/seawall-helper-<arch>` and writes or checks `helper/SHA256SUMS`. `cargo run --locked -p xtask -- helper-test --target <triple>` runs the helper's tests for one musl target with the same flags. `rust-toolchain.toml` gets the two musl targets, `helper/SHA256SUMS` is created with the two lines of the helper at this commit, and `helper/SHA256SUMS.previous` is created empty. The helper itself does not change: its 7 facts, 3 step types, modes, arguments and exit codes stay as task 6 left them. Nothing calls `xtask` yet: `scripts/check.sh`, `range/up.sh` and `helper/install.md` switch to it in task 8, and `scripts/check-integration.sh` in task 9, so every merge stays green.

## Dependency

M3-F (TEST-2360, CL0 task 6, the write side) is on `main` at 9add0dd, the review baseline. The branch starts there with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **Arguments.** `xtask <subcommand> <options>`, parsed by hand (no argument crate, so `sha2` stays the only dependency). `helper-build` takes `--target <triple>` at most once and `--check` at most once, in any order. `helper-test` takes `--target <triple>` exactly once. The triple is `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`, and nothing else. A missing subcommand, an unknown subcommand, an unknown option, a repeated option, a missing or unknown triple, and `helper-test` without `--target` print one line `xtask: <reason>` and the usage on standard error and exit 2.
*   **Exit codes.** 0 on success. 1 when a `cargo` run fails, an output is missing, `helper/SHA256SUMS` cannot be read or written, or a `--check` sum differs. 2 for a usage error. Each failure prints one `xtask: <reason>` line on standard error, after the output of the `cargo` run that it started.
*   **The build.** For each target, in the order x86_64 then aarch64 (or the one `--target` names): `<cargo> build --locked -p helper --bin seawall-helper --profile helper --target <triple>`, run from the workspace root, where `<cargo>` is the `CARGO` variable that `cargo run` sets, or `cargo` when it is not set. The workspace root is `CARGO_MANIFEST_DIR/../..` at compile time, made absolute. The output `target/<triple>/helper/seawall-helper` is copied to `target/helper/seawall-helper-<arch>` (`x86_64` or `aarch64`), the folder created when needed. A `CARGO_TARGET_DIR` or `CARGO_BUILD_TARGET_DIR` in the environment is removed from the child's environment, so the outputs and the remapped paths are always under `<workspace>/target`.
*   **The flags.** The child gets `CARGO_ENCODED_RUSTFLAGS` with the four flags of "Reproducible builds", separated by the `0x1f` byte: `-C target-feature=+crt-static`, `-C linker=rust-lld`, `--remap-path-prefix=<workspace>=/seawall` and `--remap-path-prefix=<cargo home>=/cargo`. `<cargo home>` is `CARGO_HOME` when set, else `$HOME/.cargo`. The encoded form keeps a folder whose name holds a space as one flag, where `RUSTFLAGS` splits on spaces. `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` and every `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` are removed from the child's environment, so no outside flag changes the bytes. One function builds this environment, and `helper-build` and `helper-test` both call it, so the flags live in one place, as "The aarch64 test" asks. The design's "with `RUSTFLAGS` set by itself" and "the same `RUSTFLAGS`" become "with the flags set by itself in `CARGO_ENCODED_RUSTFLAGS`": this task corrects both sentences of [check_library.md](../../designs/check_library.md).
*   **`helper/SHA256SUMS`.** Without `--check` and without `--target`, `helper-build` writes the file: exactly the two lines `<64 lower-case hex>  seawall-helper-x86_64` and `<64 lower-case hex>  seawall-helper-aarch64`, in that order, each ending in a newline, written to `helper/SHA256SUMS.new` and renamed over the file. With `--target` and without `--check`, it builds that target, prints its line on standard output and leaves the file alone, because a file with one fresh and one stale line passes no check. `helper-build` always prints the line of each built target on standard output.
*   **`--check`.** It builds as above and then reads `helper/SHA256SUMS`. Without `--target`, the file's bytes must equal the two lines that the build gives. With `--target`, the line of that architecture must be in the file, word for word. A difference prints `xtask: the SHA-256 of seawall-helper-<arch> is <hex>, helper/SHA256SUMS says <hex or "no line">` for each differing architecture and exits 1. `--check` never writes the file.
*   **`helper-test`.** `<cargo> test --locked -p helper --profile helper --target <triple>`, with the environment of the build. For `aarch64-unknown-linux-musl`, it also sets `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64`. For `x86_64-unknown-linux-musl` it sets no runner. The profile `helper` builds the tested binary as it ships. Cargo ignores `panic = "abort"` for test targets, so the tests still run. On a host that is not Linux, `helper-test` prints `xtask: helper-test runs on Linux only` and exits 1, before it starts `cargo`.
*   **Code.** One file, `crates/xtask/src/main.rs`, with `#![forbid(unsafe_code)]`. The pure parts are functions with unit tests in the same file: argument parsing, the flags and the environment changes, the sums lines and the `--check` comparison. The parts that run `cargo` stay thin. Standard output and standard error of the child `cargo` go through to the caller.
*   **`helper/SHA256SUMS` at this commit.** Written by `cargo run --locked -p xtask -- helper-build` on macOS. Before the diff review, `helper-build --check` runs in the `rust:1.100.1` Linux container on a copy of the tree in another folder, and the result is recorded under "## Test runs". `[⚠️ UNVERIFIED]` until then: the same bytes on macOS and Linux, and in two folders. If the two hosts give different bytes, the file holds the Linux build, which `ci.yml` and the `integration` job will check from task 8 on, and the difference is recorded in `docs/check-library-answers.md` under A6 for task 11 (AN1).
*   **`helper/SHA256SUMS.previous`.** Created empty: zero bytes, no line (HS2: only a release task fills it).
*   **CI.** `.github/workflows/ci.yml` and `integration.yml` run `rustup toolchain install` with no argument, which installs the channel, the components and now the targets of `rust-toolchain.toml`. No workflow changes. Nothing in `scripts/check.sh` builds the musl targets yet, so the added download is the only change in CI. `[⚠️ UNVERIFIED]` that rustup 1.29.4 installs the `targets` of the file: checked by the pull request's `ci` run, whose log shows the two targets installed.
*   **HS1.** This task creates `helper/SHA256SUMS`. From its merge on, a change to `crates/protocol`, `crates/helper`, `Cargo.lock` or `rust-toolchain.toml` changes the file in the same commit. This task changes `Cargo.lock` and `rust-toolchain.toml`, and the file it creates is written after both. **AN1.** The A6 answer gets the cross-host result only if the hosts differ (see above). Otherwise no assumption is settled here: the two-folder build is task 11's. **MS1.** `MILESTONE` stays 0.
*   **DOC1.** A new crate changes `crates/README.md` (an `xtask/` row, and "seven crates" becomes "eight crates") and `llms.txt` (the crate count "seven" becomes "eight", and a line for `crates/xtask/README.md`). `llms.txt` is outside the task's file list, and DOC1 names it for a new crate.
*   **Out of scope.** The `helper-build` step of `scripts/check.sh`, the A6 macOS branch, `range/up.sh`, `helper/install.md`, `helper/README.md` and the musl targets in AGENTS.md "Before you begin" (task 8). The `helper-test` call in `scripts/check-integration.sh` and `qemu-user` in `integration.yml` (task 9). The release workflow and the rotation (task 12). `release-check` (CL6). The TEST-2360 follow-ups.

## Targets

- [ ] [Cargo.toml](../../../Cargo.toml) (Modify): `members` adds `crates/xtask`, in name order.
- [ ] [Cargo.lock](../../../Cargo.lock) (Modify): the `xtask` package, by `cargo build --locked` failing first and then `cargo update -p xtask` or a plain `cargo build`. No new third-party crate.
- [ ] `crates/xtask/Cargo.toml` (Create): package `xtask`, `version = "0.1.0"`, `publish = false`, `edition`, `license` and `rust-version` from the workspace, the dependency `sha2 = "0.11.3"` only.
- [ ] `crates/xtask/src/main.rs` (Create): `helper-build [--target <triple>] [--check]` and `helper-test --target <triple>` as the decisions say, with unit tests. Every usage error with its reason and exit 2. The two triples accepted and `x86_64-unknown-linux-gnu` refused. The encoded flags for a workspace path with a space. The removed variables. The runner set for aarch64 only. The sums text of two known hashes. `--check` equal, one line different, a line missing, an extra line, and with `--target` a match on one line while the other differs.
- [ ] `crates/xtask/README.md` (Create): what the crate is, the two subcommands with their options, outputs and exit codes, the flags and why, where the outputs go, how `helper/SHA256SUMS` is written and checked, that `helper-test` runs on Linux only and uses `qemu-aarch64` for aarch64, and the file list.
- [ ] [rust-toolchain.toml](../../../rust-toolchain.toml) (Modify): `targets = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"]`.
- [ ] `helper/SHA256SUMS` (Create): written by `cargo run --locked -p xtask -- helper-build` after every other change of this task, then checked with `--check`.
- [ ] `helper/SHA256SUMS.previous` (Create): zero bytes.
- [ ] [crates/README.md](../../../crates/README.md) (Modify): the `xtask/` row (Program `xtask`, "The build tool: builds and tests the static helper and checks `helper/SHA256SUMS`", design section "The Rust helper" of check_library.md), "seven crates" becomes "eight crates".
- [ ] [llms.txt](../../../llms.txt) (Modify): "seven crates" becomes "eight crates", and a line for `crates/xtask/README.md` after the `crates/protocol/README.md` line.
- [ ] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): "Reproducible builds" and "The aarch64 test" say `CARGO_ENCODED_RUSTFLAGS` for the flags, as the decision "The flags" says.
- [ ] Writing audit (rule 18) of `crates/xtask/README.md` and `crates/README.md`, recorded under "## Writing audit": better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one runs, one record per document and skill.
- [ ] Targeted checks while iterating: `cargo fmt --all --check`, `cargo clippy -p xtask --all-targets --locked -- -D warnings`, `cargo test -p xtask --locked`, `cargo deny check`, `scripts/check_docs.py`. Then the runs of "Deferred empirical tests", and `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   `cargo run --locked -p xtask -- helper-build` and then `-- helper-build --check` on macOS: exit 0, and `file` shows two static binaries.
*   In the `rust:1.100.1` Linux container (aarch64 host), on a copy of the tree in another folder: `helper-build --check` (the cross-host and two-folder bytes), `helper-test --target aarch64-unknown-linux-musl` (native, with `qemu-user` installed in the container for the runner), and `helper-test --target x86_64-unknown-linux-musl` under `qemu-x86_64` if the container can run it, else left to task 9's `integration` run. The record says which ran.
*   A usage error and a `--check` mismatch (a changed line in a scratch copy of `helper/SHA256SUMS`) on the built binary: exit 2 and exit 1 with their reasons.

## Unverified blind-spot risks

*   `cargo run` keeps no build lock while `xtask` runs its own `cargo build` in the same target folder. If it keeps one, the nested run waits forever. The first macOS run shows it.
*   The bytes can depend on the host (macOS or Linux), through the `rust-lld` and musl objects of the toolchain or a path that the two `--remap-path-prefix` flags do not cover. The `[⚠️ UNVERIFIED]` of "`helper/SHA256SUMS` at this commit" covers it.
*   A `.cargo/config.toml` in a parent folder of the clone, or in the cargo home, can set `build.rustflags` or a target's `rustflags`. `CARGO_ENCODED_RUSTFLAGS` takes precedence over `build.rustflags`, but a `target.<triple>.rustflags` setting is added on top. The README says that the comparison assumes no such file.

## Pre-review exclusions

*   The TEST-2360 follow-ups (the README sentence on the linked `sshd_config.d`, the drain of shell-helper plans) are helper changes outside this task.
*   Any use of `xtask` by `scripts/check.sh`, the range or CI: tasks 8 and 9.

Spec review: required

## Handoff

*   Step done: checklist.
*   Head: the commit "docs: checklist of TEST-2361".
*   Next: the spec review.
*   Read: this checklist.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
