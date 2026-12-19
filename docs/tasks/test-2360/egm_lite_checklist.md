# Checklist: the Rust helper, write side (CL0 task 6)

Macro task: 01a28b86-d4a3-7f90-95a5-b5347738ac72
Task id: test-2360
Branch: task/test-2360
Review baseline: fbf551bc351f5bf5ff6fbd1ea9e779487752122a
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, DOC1, AN1, MS1), "Order and dependencies", "Shared interfaces and where they are first defined", "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": "Linux-only code", "Tasks." task 6, and tasks 7 and 8 for what this task leaves to them), "The Rust helper" ("Crates", "Same interface", "Code rules"), "Rules of the helper" (rules 4 and 5), "Threat model" (the last paragraph), "Testing" (`refused_input.rs` and `binary.rs`), [seawall.md](../../designs/seawall.md) "The helper" (exit codes, plan id, saved state, the lock, the timer run, `reverse-failed`, the firewall check) and "Closed lists" (the 3 step types and the accounts)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (steps 1 to 3 on `crates/helper` and `crates/protocol`, and the change is heavy for the integration check), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-E, TEST-2359, CL0 task 5, is on `main` at fbf551b), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no dependency is added, and the `rustix` features stay)

## Goal

Add the write side to `crates/helper`, as CL0 task 6 of the design gives it. The binary `seawall-helper` answers `apply`, `confirm` and `reverse` for the first slice's 3 step types with the same argument rules, refusal reasons, saved state, lock, reverse timer, `reverse-failed` marker, reason lines and exit codes (0, 1, 2, 64) as the shell helper. `crates/helper/tests/refused_input.rs` gains every refused write case of `helper/tests/refused_input.sh`, and `crates/helper/tests/binary.rs` runs the built binary on every case of that script. Nothing installs or runs the binary yet: the shell helper stays in use until task 8, so every merge stays green.

## Dependency

M3-E (TEST-2359, CL0 task 5, the read side) is on `main` at fbf551b, the review baseline. The branch starts there with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **Source of each rule.** The write side ports `quit`, `enter_write_mode`, `take_lock`, `fail_reverse`, `read_fact`, `account_letter`, `account_expiry`, `timer_loaded`, `stop_unit`, `table_present`, the `save_`, `perform_` and `restore_` functions, `check_account`, `check_step`, `apply`, `write_mode_plan`, `confirm` and `reverse` of `helper/seawall-helper` at fbf551b (lines 98 to 309 and 1038 to 1609), rule for rule: the order of the checks and the effects, the refusal reasons and the failure reasons stay word for word. A rule that the port drops or changes is a defect, except where a bullet below names the change. The shell helper does not change.
*   **Arguments, in `lib.rs`.** `Command` gains `Apply { step: StepType, words: Vec<String>, plan_id: String, delay: Option<u32> }`, `Confirm { plan_id: String }` and `Reverse { plan_id: String }`, and `parse_args` replaces the "this build has no write modes" arm. The checks follow the shell's order: "apply needs a step type", "unknown step type", the word count ("<step> takes <n> parameters, a plan id and an optional guard delay"), `check_step` (with `check_account`'s three reasons, which name the account), "the plan id is not valid", then "the guard delay is not a number of seconds from 30 to 3600". `confirm` and `reverse` give "<mode> takes one plan id" and "the plan id is not valid". The forms come from `protocol::args` (`valid_plan_id`, `valid_guard_delay`, `valid_port`, `valid_addresses`, `valid_account_name`) and `protocol::tables` (`ACCOUNTS`, `NEVER_LOCKED`). A `pub fn check_step(step: StepType, words: &[&str]) -> Result<String, Refusal>` returns the step line (the step type and its words, one blank between them), so `reverse` checks its step file with the same function, as the shell does. These checks stay portable, so `refused_input.rs` runs them on every host.
*   **`write.rs`** (`#[cfg(target_os = "linux")]`) holds `apply`, `confirm` and `reverse`, each returning `Result<(), Failure>` where `Failure { code: i32, reason: String }` carries exit 1 or 2 and the reason without the prefix. The effects go through a `Target` trait (the programs, the paths of the state folder, the lock and the drop-in folder, the fact reads of `read_fact`, the owner that the drop-in gets, and the read of `/proc/self/cgroup`), with a `RealTarget` for the binary, so unit tests run each mode on a temporary folder and a fake program runner, as `inspect.rs` does with `Host`. `RealTarget` gives the drop-in owner root:root, and the fake target gives the test user's own uid and gid, so the `fchown` of the drop-in and of a restored copy succeeds as a normal user.
*   **Programs.** Each runs through `run.rs` by its table path, with the cleared environment. `run.rs` gains `run_with_input`, which writes the `nft -f -` rules to standard input. The write side adds `systemd-run`, `usermod` and `chage` to `protocol::tables::Program`. `chage -E` is not in the design's program list, which this task corrects, as task 5 added `dpkg-query`. Standard error of every program goes to `/dev/null`. In the write modes, standard output is captured where the shell reads it with `$(...)` (`passwd -S`, `getent shadow`, `systemctl show`, `nft list tables` and the fact reads) and goes to `/dev/null` everywhere else, as the shell's `exec >/dev/null 2>/dev/null` sends it.
*   **File changes.** All of them live in `fsops.rs`, so it stays the only place where the helper opens, reads, lists or changes a file, and `write.rs` calls it. The shell's `mkdir`, `mv`, `rm -rf`, `cp -p`, `cmp` and `cat` become `rustix` calls on descriptors opened with no-follow: `openat2` with `RESOLVE_NO_SYMLINKS`, `mkdirat` with mode 0700, `renameat`, `unlinkat`, `fchown`, `fchmod` and `futimens` for the owner, mode and times that `cp -p` keeps. The drop-in is written as rule 4 says: `.00-seawall.conf.new` with `O_CREAT | O_EXCL` in the folder opened with no-follow, after an `unlinkat` of a stale one, then `fchown` root:root, `fchmod` 0644 and `renameat` to `00-seawall.conf`. The restore of `sshd_conf` in `restore_ssh` (the shell's `cp -p` and then `cmp -s`) writes `.00-seawall.conf.new` in the same no-follow folder with `O_CREAT | O_EXCL`, after an `unlinkat` of a stale one, sets the saved owner, mode and times on that descriptor, compares its bytes with the saved copy, and then does a `renameat` to `00-seawall.conf`. Every failure on that path gives `cannot put back <drop-in>`. One exception to the no-follow reads: `/proc/self/cgroup` is read through `/proc/self`, a symbolic link, so `fsops.rs` reads it with `std::fs::read`, as the shell's `cat` does. The write modes set `umask(0o077)` first, as `enter_write_mode` does.
*   **Saved state.** Its files and their forms stay the shell's (`step`, `sshd_conf`, `status`, `expire`, `table`, `reverse-failed`), so the Rust `reverse` and `confirm` act on a saved state that the shell helper wrote, and the other way round, across task 8's switch. The shell reads `step`, `status`, `expire` and `table` with `$(cat ...)`, which cuts every trailing newline. The Rust reads cut trailing newlines the way `run::text` does before every comparison, so a step file that ends in two newlines is accepted, as the shell accepts it. The device and inode record of rule 4 belongs to the step types that come with it (CL3 `sshd_set`, CL7 `file_restrict`), and is not added here.
*   **The lock.** `/var/lib/seawall-target/.lock`, opened with `O_CREAT | O_APPEND` and no-follow, taken with `rustix::fs::flock` and `LockExclusive`. The timer's own reverse waits with no limit. Every other run tries `NonBlockingLockExclusive` every 100 ms for 60 seconds, then gives "another run of the helper held /var/lib/seawall-target/.lock for 60 seconds". The descriptor stays open until the exit.
*   **The timer's own run.** As `write_mode_plan`: a line of `/proc/self/cgroup` that ends in `:/system.slice/seawall-reverse-<plan id>.service`, or else `systemctl show -p MainPID --value` equal to `std::process::id()`.
*   **`read_fact`.** A method of `Target`. `perform_ssh` and `perform_firewall` read `ssh_password_login` and `listening <port>` through it: `RealTarget` calls `inspect::run`, and the fake target calls `inspect::run_on` with a fake `Host` or returns a set value. A `Cannot` gives the empty value, as the shell drops the reason.
*   **Rule 5 (`busy`).** Not added in CL0: the interface stays the shell's, and the shell does not refuse a second `ssh_disable_password_login` plan that shares the drop-in. Rule 5 comes with the step types of CL7.
*   **`main.rs`.** A write mode prints nothing on stdout, and one line `seawall-helper: <reason>` on stderr for exit 1 or 2. A failed write of that line still exits with the mode's code.
*   **Tests.**
    *   `crates/helper/tests/common/mod.rs` (Create): the case list of `helper/tests/refused_input.sh` in one place, each refused case with its words and the shell's reason, and the accepted cases split into read-only and write. Both test files include it, so the two runs cannot drift apart. It starts with `#![allow(dead_code)]` and a comment that says why: each test crate that includes it uses only some of its items, and `cargo clippy --all-targets -- -D warnings` fails on the rest. This file is outside the task's file list on purpose.
    *   `crates/helper/tests/refused_input.rs`, every host: every refused case of the shell script (modes, step types, ports, addresses, accounts, plan ids with `apply`, `confirm` and `reverse`, a guard delay in the place of the plan id, guard delays, extra and missing arguments, the metacharacter loop with each of its 19 positions and the leading `-`, the inspect refusals) on `parse_args`, each with its exact reason, and the accepted cases return `Ok`. The "this build has no write modes" cases go. A case count at the end catches a dropped case.
    *   `crates/helper/tests/binary.rs`, `#![cfg(target_os = "linux")]`: runs `env!("CARGO_BIN_EXE_seawall-helper")` on each refused case with standard input `/dev/null` and checks exit 64, no stdout and exactly one stderr line, `seawall-helper: <reason>`. It runs each accepted case and checks that the exit is not 64. As a normal user, an accepted write case fails at the state folder (exit 1) and changes nothing. As root, as the shell test does without `--on-target`, it refuses to run unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then it skips the accepted write cases.
    *   Unit tests in `write.rs` with the fake target: for each step type, the order "saved state, then `systemd-run`, then the step", the saved files and their forms, a failed step that restores (exit 1, the saved state removed), a failed restore (exit 2, `reverse-failed` left), a failed `systemd-run` (exit 1, no step run), "already has a saved state", "already has a scheduled reverse", each precondition, the timer's own run found by a cgroup line fed through the target, a step file that ends in two newlines (accepted), `confirm` on a marker (exit 2), `reverse` of each broken saved state (no step file, two lines, a step line that breaks the input rules or does not read back the same, a bad letter, a bad expiry, a wrong table name), the restore of `account_lock` for `L`, `P` and `NP` with an empty and a numeric expiry and with no `expire` file, and the firewall rules for ports 1, 22 and 65535 with IPv4 only, IPv6 only and both. The lock: a second run that finds it held waits and then gives the 60-second reason (with the wait made short in the test).
    *   Local runs on the macOS build machine: `cargo test -p helper`, `cargo clippy -p helper --all-targets -- -D warnings`, and the same clippy with `--target x86_64-unknown-linux-musl`. The Linux-only tests run in a Linux container before the diff review when one is available, else in the pull request's `ci` run, and the record says which.
*   **HS1.** `helper/SHA256SUMS` does not exist until task 7 creates it, so this task changes no checksum file. **AN1.** No assumption is settled here. **MS1.** `MILESTONE` stays 0.
*   **Out of scope.** `xtask`, the musl targets and `helper/SHA256SUMS` (task 7). Any use of the binary by the gateway, the executor or the range, `helper/README.md`, `helper/install.md`, `docs/threat-model.md`, `scripts/check.sh` and the deletion of `helper/tests/refused_input.sh` (task 8). The signed plan block on standard input (CL1). The follow-ups of TEST-2359 stay where they are.

## Targets

- [x] `crates/helper/src/write.rs` (Create): `apply`, `confirm`, `reverse`, `Target`, `RealTarget`, `Failure`, their unit tests.
- [x] [crates/helper/src/lib.rs](../../../crates/helper/src/lib.rs) (Modify): the three write `Command` variants, `check_step`, the write arm of `parse_args`, `pub mod write` under the Linux `cfg`, the module comment.
- [x] [crates/helper/src/main.rs](../../../crates/helper/src/main.rs) (Modify): the write modes and their exit codes.
- [x] [crates/helper/src/run.rs](../../../crates/helper/src/run.rs) (Modify): `run_with_input`, and output to `/dev/null` for the write modes.
- [x] [crates/helper/src/fsops.rs](../../../crates/helper/src/fsops.rs) (Modify): the no-follow folder open, `mkdirat`, `renameat`, `unlinkat`, the drop-in write, the copy with owner, mode and times, the recursive remove of a saved state and the read of `/proc/self/cgroup`. The module comment says it is the file access of both sides, the only place where the helper opens, reads, lists or changes a file.
- [x] [crates/protocol/src/tables.rs](../../../crates/protocol/src/tables.rs) (Modify): `Program::SystemdRun`, `Usermod` and `Chage` with their paths, after they are checked. The `Program` comment "These are the ones that the read side runs" says that the table holds the programs of both sides. `/usr/bin/systemd-run` (`systemd`), `/usr/sbin/usermod` (`passwd`) and `/usr/bin/chage` (`passwd`) on Debian 13 and Ubuntu 24.04: checked in the file lists of packages.debian.org and packages.ubuntu.com, recorded under "Program paths".
- [x] `crates/helper/tests/common/mod.rs` (Create): the shared case list.
- [x] [crates/helper/tests/refused_input.rs](../../../crates/helper/tests/refused_input.rs) (Modify): the refused write cases with the shell's reasons, the accepted write cases.
- [x] `crates/helper/tests/binary.rs` (Create): the built binary on every case.
- [x] [docs/dependencies.md](../../dependencies.md) (Modify): the `rustix` row names the system calls of the write side (`flock`, `mkdirat`, `renameat`, `unlinkat`, `fchown`, `fchmod`, `futimens`, `umask`). No feature changes.
- [x] [crates/helper/README.md](../../../crates/helper/README.md) (Modify): the write modes, their output and exit codes, `write.rs`, `tests/binary.rs` and `tests/common/mod.rs` in the file list, the first paragraph says the crate is the port of both sides, the `src/fsops.rs` line says all file access of both sides, and the sentence on the refused write modes goes (DOC1).
- [x] [crates/README.md](../../../crates/README.md) (Modify): the `helper/` row says "The Rust port of the helper, read and write sides, not yet installed".
- [x] [llms.txt](../../../llms.txt) (Modify): the `crates/helper/README.md` line says "the Rust port of the helper, read and write sides, seawall-helper, not yet installed".
- [x] [crates/protocol/README.md](../../../crates/protocol/README.md) (Modify, if its `tables.rs` line needs it): the program table holds the programs of both sides.
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): the list of programs in "Code rules" adds `chage`, the `rustix` call list adds the calls the write side uses, and "Testing" says that `binary.rs` also runs each accepted write case and checks that its exit is not 64.
- [x] Writing audit (rule 18) of `crates/helper/README.md`, `crates/README.md`, `docs/dependencies.md` and `crates/protocol/README.md` if it changes, recorded under "## Writing audit": better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one runs, one record per document and skill.
- [x] Targeted checks while iterating, then `scripts/check.sh` once before the diff review.

## Program paths

*   `/usr/bin/systemd-run`: in the file list of `systemd` on packages.debian.org (trixie, amd64) and packages.ubuntu.com (noble, amd64), checked 2026-12-19.
*   `/usr/sbin/usermod` and `/usr/bin/chage`: in the file list of `passwd` on packages.debian.org (trixie, amd64) and packages.ubuntu.com (noble, amd64), checked 2026-12-19. `dpkg -S` in the `debian:13` and `ubuntu:24.04` images gives the same paths.

## Test runs

*   macOS: `cargo test -p helper`, `cargo clippy -p helper -p protocol --all-targets -- -D warnings` and the same clippy with `--target x86_64-unknown-linux-musl` pass.
*   Linux container (`rust:1.100.1`, aarch64): `cargo test -p helper -p protocol --locked` passes as root with `SEAWALL_HELPER_TEST_AS_ROOT=1`, and `cargo test -p helper --locked` passes as uid 1000, with the accepted write cases of `binary.rs`.

## Writing audit

*   `crates/helper/README.md`, better-writing: four sentences over the 22-word limit of a concept page (the restore of the drop-in, the exit codes of a write mode, the `src/lib.rs` and `src/write.rs` lines), each split in two or three. The `src/fsops.rs` sentence of task 5 is over by three words and stays, as a list of four actions.
*   `crates/helper/README.md`, no-ai-slop: detect mode found no pattern of the skill. No edit.
*   `crates/helper/README.md`, humanizer: no finding. No edit.
*   `crates/README.md` (the `helper/` row), better-writing, no-ai-slop and humanizer: no finding.
*   `docs/dependencies.md` (the `rustix` row), better-writing, no-ai-slop and humanizer: no finding. The row is a list of system calls.
*   `crates/protocol/README.md` did not change: its `tables.rs` line already says "the programs that the helper runs".

## Deferred empirical tests

*   The Linux-only tests (`write.rs`, `binary.rs`) cannot run on the macOS build machine. They run in a Linux container or in the `ci` job of the pull request.
*   The write modes on a range machine, with real `sshd`, `nft`, `usermod`, `chage` and `systemd-run`, run in task 8's range run (`range/test-m1.sh` and M2's range test against the Rust binary). This task tests the order and the reasons with the fake target.

## Unverified blind-spot risks

*   A program path that differs on one distribution makes a step fail on that target with exit 1 and the target as before. The `[⚠️ UNVERIFIED]` check of the program paths covers it before the code is written.
*   The 60-second wait polls the lock every 100 ms, where `flock -w 60` blocks. A run can then lose the lock to a later one that asks between two polls. Each run still holds the lock alone, so only the order of waiting runs differs.
*   `futimens` keeps the access and modification times that `cp -p` keeps, but not the inode change time, which no copy keeps.

## Pre-review exclusions

*   The TEST-2359 follow-ups (`glob`, `match_flags`, the `read_config` cap, README wording) are read-side changes, outside this task.
*   The device and inode record of rule 4, the signed plan block and `--boot`: later milestones.

Spec review: required

## Code-review fixes

*   [1] `crates/helper/src/write.rs`: the `ssh_disable_password_login` precondition checks the drop-in folder with the new `fsops::is_dir_no_follow` (`crates/helper/src/fsops.rs`), which opens it as `open_dir` does, with `RESOLVE_NO_SYMLINKS`. A linked `sshd_config.d` now quits 1 with "<drop-in folder> is not a directory" before the saved state and the timer exist. `apply_preconditions` tests a linked `sshd_config.d`: exit 1, no saved state, no drop-in in the real folder. The P2 in `followups.md` is done by this fix.
*   Runs: `cargo fmt --all --check` and `cargo clippy -p helper --all-targets --target x86_64-unknown-linux-musl -- -D warnings` pass on macOS. `cargo test -p helper --locked` passes in the `rust:1.100.1` Linux container as root with `SEAWALL_HELPER_TEST_AS_ROOT=1`.
*   No user-facing document changed, so no writing audit.

## Handoff

*   Step done: code-review fixes, finding [1] of `code-review.md` fixed.
*   Head: the commit "fix: refuse a linked drop-in folder before apply (TEST-2360)". Fix-diff base: c4fd8681e6dadb669841f07fd8b4b696172cd767.
*   Next: the fix-diff review round (rule 16) on `git diff c4fd8681e6dadb669841f07fd8b4b696172cd767`.
*   Read: this checklist ("Code-review fixes"), `code-review.md`, `diff-review.md`.

## Known risks

*   None open. Spec review round 2 was the last round (rule 14), and its 1 P1, 1 P2 and 1 P3 are fixed in this checklist.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
