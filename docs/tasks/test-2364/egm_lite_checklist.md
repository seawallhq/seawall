# Checklist: `seawall-range-test` with `refused-forced` (CL0 task 10)

Macro task: 01a28b86-d957-7bff-86c4-39703b2d48c4
Task id: test-2364
Branch: task/test-2364
Review baseline: cfe74a978d5144acfc1f8eeffecc33b7393c49cb
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined", "CL0 Rust helper" ("Pass when", "Interfaces": "Linux-only code", "Tasks." task 10, and task 9, which changes `scripts/check-integration.sh` too), "Testing" ("On the range": the `seawall-range-test` paragraph and the `refused-forced` row), "The Rust helper", "Threat model"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 9 runs `scripts/tests/test_check_integration.sh`, and "The integration check", step 2, which this task extends), rule 3 (Records), rule 8 (gate file `scripts/check-integration.sh`: "## Gate changes" and the owner's `Accepted by: owner`), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-H, TEST-2362, CL0 task 8, is on `main` at cfe74a9), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: the direct dependencies of `crates/range-test`)

## Goal

Create the crate `crates/range-test` with the program `seawall-range-test` and its first case, `refused-forced`, as CL0 task 10 of the design gives it. The case sends every refused case of `crates/helper/tests/refused_input.rs` through the forced commands of the range machines, as `seawall-read` and as `seawall-write`, and checks that each call is refused: exit 64 from the helper, or `sudo`'s refusal when the account's sudoers rule does not cover the words (the `refused-forced` row of "Testing"). `scripts/check-integration.sh` runs the case after `range/test-m1.sh` and `range/test-m2.sh`, with the label `range-test`. The helper, the range scripts and the two shell range tests do not change.

## Dependency

M3-H (TEST-2362, CL0 task 8, "Switch to the Rust helper") merged as cfe74a9, the review baseline. The branch starts at cfe74a9 with a clean tree. Task 9 (aarch64 tests) also changes `scripts/check-integration.sh` but is not a dependency: the two changes touch different lines, and whichever merges second rebases (rule 6).

Rebase: task 9 (M3-I, TEST-2363) merged first as 7835d0e, and the branch was rebased onto it. Both sides are kept in the files the two tasks share: `scripts/check-integration.sh`, `scripts/tests/test_check_integration.sh`, `AGENTS.md`, `scripts/README.md` and `docs/designs/check_library.md`. The owner's `Accepted by: owner` line under "## Gate changes" was written after that rebase, so it covers the merged `scripts/check-integration.sh`. Diff review round 3 (rebase) reviewed the rebased head 05f7ecf.

## Decisions

*   **The program.** Package `range-test`, bin `seawall-range-test`, `publish = false`, workspace `edition`, `license` and `rust-version`. Usage: `seawall-range-test --run <run folder> [--case <name>]`. Without `--case`, it runs every case, which is `refused-forced` alone in this task. A missing `--run`, an unknown case, a repeated or unknown flag, or a run folder without a readable `scope.toml`, `read_key` or `write_key` is a usage error: one stderr line and exit 2. Off Linux, `main` prints `seawall-range-test: Linux only` to standard error and exits 64 (design "Linux-only code"). Each case that passes prints `ok <case>`. The first failure prints `FAIL <case>: <what differed>` and stops. The last line is `range-test: PASS` (exit 0) or `range-test: FAIL <case>` (exit 1), as `test-m1.sh` and `test-m2.sh` end.
*   **One file.** `crates/range-test/src/main.rs` holds the program. The pure parts, the argument parsing, the sendable filter, the expected outcome and the `scope.toml` loader, are portable functions with unit tests in a `#[cfg(test)]` module of `main.rs`, so `cargo test --workspace` checks them on macOS too. Off Linux, `main` does not reach them, so each portable item carries `#[cfg_attr(not(target_os = "linux"), allow(dead_code))]`, and the non-test build of `cargo clippy --all-targets -- -D warnings` passes on macOS. The SSH part is `#[cfg(target_os = "linux")]`.
*   **The cases, from one list.** `main.rs` includes the helper's case list with `#[path = "../../helper/tests/common/mod.rs"] mod cases;` and uses `cases::refused()`, so `refused_input.rs`, `binary.rs` and the range case read the same list and cannot drift apart. `crates/helper` does not change. The module names `protocol::tables::ACCOUNTS`, so `range-test` depends on `protocol` by path. A unit test asserts that `cases::refused().len()` equals `cases::REFUSED_COUNT`. `crates/helper/tests/common/mod.rs` stays as it is (HS1), and `crates/range-test/README.md` records the coupling: the module must not use a dev-dependency of the helper that `range-test` lacks.
*   **Sendable cases.** The forced command is `set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND` (`range/provision.sh`), which splits the command on blanks. A case with no words, an empty word or a word that holds whitespace (blank, tab, newline) reaches the helper as other words, so it is not sent, as `test-m2.sh` does. A sent case is its words joined by one space. The program prints how many cases it sent and how many it did not send, and fails when it sent none. Glob characters reach the helper unchanged because of `set -f`.
*   **The expected outcome.** One pure function `expected(account, words)` returns `Helper` or `Sudo`, from the rules of `helper/sudoers.d/seawall`: `seawall-read` runs `inspect` with any words. `seawall-write` runs `apply`, `confirm` and `reverse` with any words, and `inspect helper_checksum` exactly. `Helper` passes on exit 64, no standard output and a standard error of exactly `seawall-helper: <reason>` and a newline, with the case's `reason`, as `crates/helper/tests/binary.rs` checks. `Sudo` passes on exit 1, no standard output and a standard error line that starts with `sudo: `. Every sent case goes through both accounts, so the case covers both forced commands (the `refused-forced` row: "the forced commands of both accounts"). Unit tests cover each account with `inspect`, `apply`, `confirm`, `reverse`, an unknown mode and `inspect helper_checksum`.
*   **The machines.** Every `[[target]]` of `<run>/scope.toml` (`name`, `host`, `port`, `host_key`), which `range/up.sh` writes with the host key of each machine: the four machines, so both distributions. The refused cases change nothing on a machine: before the first case, the case reads `inspect pending` as `seawall-read` on each machine, and after the last case it reads it again and requires the same answer, so a state that `test-m2.sh` leaves on a planted machine does not fail it. A `scope.toml` with no target or an empty `host_key` fails the case. The loader reads only these four keys and ignores any other key (no `deny_unknown_fields`), so a later scope key, such as the `profile` of CL2, does not break the case.
*   **SSH.** `russh` client as the gateway uses it (`crates/gateway/src/read.rs`): `ring` and `cipher-aes-gcm`, the key loaded with `russh::keys::load_secret_key` from `<run>/read_key` or `<run>/write_key`, the server key accepted only when it equals the `host_key` of the target (parsed with `russh::keys::PublicKey::from_openssh`), no agent and no other identity. One session per machine and account, one `exec` channel per case, run in order on a `tokio` current-thread runtime. Each call reads channel messages until `channel.wait()` returns `None` (the close), as `run_command` in `crates/gateway/src/read.rs` does, and keeps the exit status wherever it comes. A call with no exit status fails the case. Each call has a 120-second limit, as `target_ssh` of `test-m2.sh`, and the connection has a 10-second limit. A timeout or a lost session fails the case with the machine, the account and the words. The client follows `connect` and `run_command` of `read.rs` but does not depend on `gateway`: the CL1 cases test the gateway from the range test, so the range test does not link the code under test, and `gateway` brings `evidence`, `checks` and `nix` with it.
*   **Dependencies.** `protocol` (path), `russh = 0.66.2` and `tokio = 1.54.2` with the gateway's features (`rt`, `net`, `time`), `serde = 1.0.230` (`derive`) and `toml = 1.2.3` with the gateway's features, for `scope.toml`. All are the newest stable releases on 2026-12-19 (`cargo search`) and already in `Cargo.lock`. The design's file list also names `ssh-key` and `serde_json`. This case does not use them: `russh::keys` is the `ssh-key` crate that `russh` re-exports, and the case writes no JSON. So they are left to the task that first uses them (CL1's `signed-plans`), and the task 10 entry of check_library.md says so. This narrowing of the task's file list waits for the coordinator's confirmation ([followups.md](followups.md)).
*   **`scripts/check-integration.sh`.** After `range/test-m2.sh`: `cargo run --locked --release -p range-test -- --run "$dir/run" --case refused-forced || { failed=range-test; exit 1; }`. `range/down.sh` runs from the existing trap, so a failed case still stops the range and prints the console logs. The header comment names the step. Nothing else in the script changes.
*   **`scripts/tests/test_check_integration.sh`.** A stub `cargo` first on `PATH` records `cargo $*` and fails when `STUB_FAIL=range-test`. The heavy runs expect the `cargo run --locked --release -p range-test -- --run <dir>/run --case refused-forced` call between `test-m2` and `down`. New cases: a failed `range-test` calls `down.sh` and ends with `check-integration.sh: FAIL range-test`, and a failed `test-m2.sh` calls no `cargo`. The header comment names the step.
*   **HS1.** `Cargo.lock` changes, so `cargo run --locked -p xtask -- helper-build` writes `helper/SHA256SUMS` again. The helper's sources and dependencies do not change, so the bytes are expected to stay the same, and `helper-build --check` in `scripts/check.sh` proves it.
*   **AN1.** This task settles no assumption. Task 11 records the range runs in `docs/check-library-answers.md`.

## Change targets

- [x] [Cargo.toml](../../../Cargo.toml) (Modify): `members` adds `crates/range-test`.
- [x] [Cargo.lock](../../../Cargo.lock) (Modify): the `range-test` package, written by `cargo build`, no new crate.
- [x] `crates/range-test/Cargo.toml` (Create): as "Dependencies" says.
- [x] `crates/range-test/src/main.rs` (Create): as "The program" to "SSH" say, with the unit tests.
- [x] `crates/range-test/README.md` (Create): what the program is, its usage, the `refused-forced` case, the exit codes and last lines, Linux only, that CL1 and CL2 add the other cases of "Testing", and that `main.rs` includes `crates/helper/tests/common/mod.rs` with `#[path]`.
- [x] [helper/SHA256SUMS](../../../helper/SHA256SUMS) (Modify only if `helper-build` changes it, HS1). Not changed: `helper-build --check` of `scripts/check.sh` gives the same bytes.
- [x] [scripts/check-integration.sh](../../../scripts/check-integration.sh) (Modify, gate file): the step and the header.
- [x] [scripts/tests/test_check_integration.sh](../../../scripts/tests/test_check_integration.sh) (Modify): the `cargo` stub and the cases.
- [x] [AGENTS.md](../../../AGENTS.md) (Modify): "The integration check", step 2, names the `range-test` step after `range/test-m2.sh`.
- [x] [scripts/README.md](../../../scripts/README.md) (Modify): the `check-integration.sh` row names the `refused-forced` case.
- [x] [range/README.md](../../../range/README.md) (Modify): the file list and a short section on `seawall-range-test --case refused-forced`, linking `crates/range-test/README.md`.
- [x] [helper/README.md](../../../helper/README.md) (Modify): the `refused_input.sh` line says that `crates/range-test` sends the cases of `refused_input.rs` through the forced commands too. [crates/helper/README.md](../../../crates/helper/README.md) (Modify): the `tests/common/mod.rs` line names `crates/range-test` as a third reader.
- [x] [crates/README.md](../../../crates/README.md) (Modify): the `range-test/` row and "nine crates".
- [x] [llms.txt](../../../llms.txt) (Modify): "nine crates" and a line for `crates/range-test/README.md`.
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): the task 10 entry names `protocol` and `tokio`, and says that `ssh-key` and `serde_json` come with the case that first uses them. "Testing", "On the range", the paragraph that opens with "The Rust test", gives `seawall-range-test --run <run folder> [--distribution <d>] [--case <name>]` and says "CL0 task 10 creates it with `refused-forced`. CL1 adds the signed-plan cases". The Range row of the comparison table (line 232) and the `integration` job bullet (line 1192) say that `seawall-range-test --case refused-forced` runs from CL0.
- [x] [docs/designs/domain_assessment.md](../../designs/domain_assessment.md) (Modify): "The range test" gives `seawall-range-test --suite domain --run <run folder>`, and the "CL2 has merged" item gives `seawall-range-test --run <run folder>`. The crate-order line (about line 1497) says "`range-test` (CL0)", and the "CL1 has merged" item no longer names `crates/range-test` exists as a CL1 result.
- [x] Other mentions found with `git grep -n 'check-integration\|test-m2.sh\|crates/\*\|eight crates'` outside `docs/tasks/`, updated where they describe the integration steps or the crate count.
- [x] Writing audit (rule 18) of each changed user-facing document: `crates/range-test/README.md`, `crates/README.md`, `scripts/README.md`, `range/README.md`, `helper/README.md`. better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one runs, recorded under "## Writing audit", one record per document and skill.
- [x] Targeted checks while iterating: `cargo fmt --all --check`, `cargo clippy -p range-test --all-targets --locked -- -D warnings` (on macOS, so the non-Linux build is checked), `cargo test -p range-test --locked`, `shellcheck scripts/check-integration.sh scripts/tests/test_check_integration.sh`, `bash scripts/tests/test_check_integration.sh`, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   On macOS: `cargo run -p range-test -- --run /nonexistent` prints `seawall-range-test: Linux only` and exits 64. Done in the build step: it does.
*   The range: `range/up.sh`, `range/test-m1.sh`, `range/test-m2.sh`, then `seawall-range-test --run <range dir>/run --case refused-forced` on <range host>, with <range user> and <range dir> from the range settings file, when the host can run the range. It ends with `range-test: PASS`, and the time of the case is noted in the diff-review round.
*   A negative run on the same range: the case with a scratch copy of the run folder whose `scope.toml` holds another machine's `host_key` fails at the connection, not as a pass.
*   The `integration` run of the pull request: `check-integration.sh: PASS range`, with `ok refused-forced` and `range-test: PASS` in its log.

## Unverified blind-spot risks

*   Verified by the `integration` run 50460614089 at 8020fca (before the rebase onto 7835d0e): `ok refused-forced`, `range-test: PASS` and `check-integration.sh: PASS range`. `sudo -n` on Debian 13 and Ubuntu 24.04 refuses a command outside the account's rule with exit 1 and a standard error line that starts with `sudo: `, through `exec` in the forced command. `test-m2.sh` relies on the exit 1 only. The case checks the exit 1 and the `sudo: ` prefix for the words outside each rule, and they held on all four machines.
*   Verified by the same run. The `russh` client reports the remote exit status and the standard error stream (extended data 1) of an `exec` channel before the channel closes, so each call yields one exit code, its stdout and its stderr. The case's checks of exit 64 with empty stdout, and of exit 1 with `sudo: ` on stderr, passed for each call.
*   Verified by the same run. The case's time stays small next to the job's limit: about 340 cases, two accounts and four machines are about 2,700 channels over eight sessions, and `cargo run --release -p range-test` compiles `russh` once more in release while the machines run. Measured: the case ran from 07:42:42 to 07:44:52 UTC, about 2 min 10 s for 288 cases as each account on each of 4 machines, far below the 10-minute mark and the 60-minute job limit.

## Pre-review exclusions

*   Task 9 (aarch64 tests and `helper-test` in `scripts/check-integration.sh`), task 11 (the milestone's evidence) and task 12 (release workflow).
*   The other cases of "Testing", the admin channel and `--distribution`, which CL1 and CL2 add.
*   `range/test-m2.sh`'s own `refused-input` case stays as it is ("Pass when": M2's range test passes unchanged). CL2 task 10 deletes it.
*   `.github/workflows/integration.yml` does not change: the job already installs the Rust toolchain that `range/up.sh` uses to build the helper.

## Writing audit

*   `crates/range-test/README.md` (new). better-writing: split five sentences over 22 words (the opening, the case's first sentence, the usage-error row, the SSH client, the files line), replaced three banned modals, split the opening and the files paragraphs to four sentences at most. no-ai-slop (detect, then edit): bold labels on four long bullets of "The case refused-forced" became `###` sections, the 6-sentence "What passes" became two paragraphs. humanizer: no stock phrases, staged reveals or closers found. No change.
*   `crates/README.md` (the `range-test/` row, "nine crates"). better-writing: row under the limit, no change. no-ai-slop: no finding. humanizer: no finding.
*   `scripts/README.md` (the `check-integration.sh` row). better-writing: the added clause stays within the row's sentence. No change. no-ai-slop: no finding. humanizer: no finding.
*   `range/README.md` (file list line, section "The Rust range test"). better-writing: split the 25-word sentence on what the case sends. no-ai-slop: no finding. humanizer: no finding.
*   `helper/README.md` (the `refused_input.sh` line). better-writing: split the added 24-word sentence in two. no-ai-slop: no finding. humanizer: no finding.
*   `crates/helper/README.md` (the `tests/common/mod.rs` line). better-writing: replaced a banned modal, split the added sentence. no-ai-slop: no finding. humanizer: no finding.

## Gate changes

*   `scripts/check-integration.sh`

The owner's acceptance line goes here.

Accepted by: owner

Spec review: required

## Code-review fixes

*   [x] Finding 1 (nit), `crates/range-test/src/main.rs`: `check_run_folder` also requires `std::fs::metadata(..).is_file()`, so a directory in place of `scope.toml`, `read_key` or `write_key` gives the usage error and exit 2. The unit test `a_run_folder_needs_its_three_files` asserts that a directory named `write_key` fails. Closes diff review round 1, finding [3], in `followups.md`.
*   [x] Finding 2 (nit), `AGENTS.md` "The integration check": the test checks both steps "with stub range scripts and a stub `cargo`". Closes diff review round 1, finding [2], in `followups.md`.

## Handoff

*   Step done: triage of diff review round 3 (rebase), verdict LGTM, with records-only fixes of its P2 and P3 [3].
*   Head: the commit "docs: triage of diff review round 3 of TEST-2364".
*   Next: merge.
*   Read: diff-review.md (Round 3), followups.md.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
