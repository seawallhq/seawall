# Checklist: the Rust helper, read side (CL0 task 5)

Macro task: 01a28b86-d2a9-7d1d-acc9-89ea2b047a78
Task id: test-2359
Branch: task/test-2359
Review baseline: c85a7c73ce515d816b269b5ebe931cc6d27704a9
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined", "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": "Linux-only code", "Tasks." task 5, and tasks 6 to 8 for what this task leaves to them), "The Rust helper" ("Crates", "Same interface", "Code rules", "Reproducible builds" for the profile, "`helper_checksum`"), "Rules of the helper" (rules 1 to 3), "Threat model" (the last paragraph), "Testing" (`refused_input.rs` and `dependencies.rs`), [seawall.md](../../designs/seawall.md) "The helper" and "Closed lists" (the 7 facts, their arguments, values and exit codes)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (steps 1 to 4 run on the new crate, and the change is heavy for the integration check), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-C, TEST-2357, CL0 task 3, is on `main` at c85a7c7), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: `rustix` is new, `sha2` is added to a new crate)

## Goal

Add `crates/helper`, the Rust port of the read side of `helper/seawall-helper`, as CL0 task 5 of the design gives it. The binary `seawall-helper` answers `inspect <fact> [<argument>]` for the first slice's 7 facts with the same argument rules, refusal lines, values, `cannot read` lines and exit codes (0, 1, 64) as the shell helper. The facts read their raw outputs through `std::process::Command` and the files through `rustix`, and turn them into values with the parsers of `crates/protocol/src/parse/` (task 3). The write modes are task 6. Nothing installs or runs the binary yet: the shell helper stays in use until task 8, so every merge stays green.

## Dependency

M3-C (TEST-2357, CL0 task 3, the parsers) is on `main` at c85a7c7, the review baseline. M3-B (`crates/protocol`, task 2) and M3-D (task 4) are on `main` too. The branch starts at c85a7c7 with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **Source of each rule.** The read side ports `inspect`, `run_fact`, `fact_reason`, `refuse`, `cannot` and the `fact_*` functions of `helper/seawall-helper` at c85a7c7 (lines 1 to 66 and 312 to 1036), rule for rule: the order of the checks, the refusal reasons and the `cannot` reasons stay word for word. A rule that the port drops or changes is a defect, except where a bullet below names the change. The shell helper does not change.
*   **Modes in this task.** `lib.rs` parses the words into `pub enum Command { Inspect { fact: Fact, argument: Option<String> } }` with `pub fn parse_args(words: &[&str]) -> Result<Command, Refusal>`, where `pub struct Refusal(pub String)` holds the reason without the `seawall-helper: ` prefix. No words gives "no mode", a mode other than the four gives "unknown mode", and `apply`, `confirm` and `reverse` give "this build has no write modes" (exit 64) until task 6 replaces that arm. The `inspect` checks are those of the shell, in its order and with its reasons: "inspect needs a fact", "unknown fact", "<fact> takes no argument", "account_state takes one account name", "the account name is not valid", "listening takes one port", "the port is not valid", "package_version takes one package name", "the package name is not valid". The forms come from `Fact::from_name` and `Fact::check_arguments` of `crates/protocol` (design "Interfaces": "which `read.rs` and the helper both call"), and the count and form errors of `ArgError` map to the shell's reasons.
*   **`main.rs`.** Thin. On Linux: `parse_args` of the words after the program name, a refusal prints `seawall-helper: <reason>` on stderr and exits 64, else `inspect::run`, which prints the value and a newline on stdout and exits 0, or prints one line `seawall-helper: cannot read <fact>: <reason>` on stderr and exits 1, with nothing on stdout. Output goes through `writeln!` on a locked handle, never `println!` or `eprintln!`, which panic on a failed write (EPIPE on a closed stdout) and with `panic = "abort"` end the helper on SIGABRT: a failed write exits 1, as the shell's `printf` under `set -e` does. Each word of `args_os` becomes text with `to_string_lossy` before `parse_args`: a word that is not UTF-8 then holds U+FFFD, which no mode, fact name or form accepts, so the checks run in the shell's order and give its reasons ("unknown mode", "unknown fact", "<fact> takes no argument" or "the ... is not valid"), exit 64. A `lib.rs` test covers each position. Off Linux: `seawall-helper: Linux only` on stderr and exit 64, as "CL0 Rust helper", "Interfaces" says. "The Rust helper", "Code rules" says "exits 1" for the same case: this task corrects that sentence of the design to 64 and the line, so the two sections agree.
*   **`#![forbid(unsafe_code)]`** in `lib.rs` and `main.rs`. `inspect.rs`, `fsops.rs` and `run.rs` are `#[cfg(target_os = "linux")]` modules of `lib.rs`.
*   **`run.rs`.** `pub fn run(program: Program, args: &[&str]) -> Result<Output, RunError>`: `std::process::Command` with the program's absolute path, `env_clear()`, then `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`, standard input and standard error from and to `/dev/null` (the shell's `2>/dev/null` of `run_fact`), standard output captured. `Output` holds the exit code (`None` when a signal ended the program) and standard output as text: invalid UTF-8 bytes become U+FFFD (`String::from_utf8_lossy`), so bytes in ignored parts change nothing and a replaced character in a value fails its form, as in awk. Trailing newlines are cut before a parser sees the text, as the input model of `crates/protocol/src/parse/mod.rs` says. No shell runs, and no timeout is added: the shell helper has none.
*   **The program table.** Design "Code rules": "Each is a table entry of `crates/protocol` with its path". `crates/protocol/src/tables.rs` gets `pub enum Program` with `name()` and `path()`, holding the programs that the read side runs: `sshd` (`/usr/sbin/sshd`), `systemctl` (`/usr/bin/systemctl`), `ss` (`/usr/bin/ss`), `nft` (`/usr/sbin/nft`), `passwd` (`/usr/bin/passwd`), `dpkg-query` (`/usr/bin/dpkg-query`) and `getent` (`/usr/bin/getent`). The paths on Debian 13 and Ubuntu 24.04 (both merged-`/usr`) were checked in the file lists of the packages of [docs/dependencies.md](../../dependencies.md) "Tools on a target" for both distributions: see "## Program paths". Tasks 6 and later add their programs. A test in `crates/protocol` checks that every path is absolute and that `name()` is its last component.
*   **`fsops.rs`.** Four functions, the only file access of the read side:
    *   `read_config(path) -> Result<String, FsError>`: the text of `/etc/os-release`, `/etc/ssh/sshd_config` and each included file. It follows links as the shell (`[ -f ] && [ -r ]`, then `awk`) and `sshd` do, because `/etc/os-release` is a link to `/usr/lib/os-release` on both distributions. It refuses anything but a regular file after the links. Invalid UTF-8 as in `run.rs`.
    *   `glob(pattern) -> Vec<PathBuf>`: the pathname expansion of `for ssh_file in $ssh_pattern` under `LC_ALL=C`, written here because `dependencies.rs` allows no glob crate: per path component, `*`, `?` and bracket expressions (`[...]`, `[!...]`, ranges, and an unterminated one such as `[abc` matches literally, as in dash), a leading `.` matched only by a literal `.`, the matches in byte order. Accepted change: a backslash and a `[[:class:]]` form match only literally, where dash's expansion reads them as an escape and a class, and a unit test pins that. Support for both is a follow-up. A pattern that matches nothing gives the pattern itself, as the shell does, and the caller keeps `[ -e ] || [ -L ] || continue`: a missing path is skipped, and a link to nothing reaches `read_config` and gives "an sshd configuration file cannot be read".
    *   `open_no_follow(path) -> Result<OwnedFd, FsError>`: `openat2` with `RESOLVE_NO_SYMLINKS`, `O_RDONLY | O_CLOEXEC`, then `fstat` must show a regular file (design "`helper_checksum`": "opens `/usr/local/sbin/seawall-helper` with no-follow, hashes the file it opened"). This changes the shell, whose `sha256sum` follows links: a link at that path now gives `cannot read helper_checksum`, which the design asks for.
    *   `plan_dirs(dir) -> Result<Vec<String>, FsError>` for `pending`: absent (`[ -e ] || [ -L ]` false) gives an empty list, not a directory after links gives "<dir> is not a directory", else the names of the entries that do not start with `.` and are directories after links (`[ -d "$plan_dir" ]`).
*   **`inspect.rs`.** `pub fn run(fact: Fact, argument: Option<&str>) -> Result<String, Cannot>` with one function per fact, through a `Host` trait (`run`, `read_config`, `glob`, `exists_or_link`, `open_no_follow` and `read_to_end`, `plan_dirs`, `now`) whose real implementation calls `run.rs` and `fsops.rs`, so the unit tests of `inspect.rs` drive every branch with a fake host. Per fact:
    *   `os_release`: `read_config("/etc/os-release")`, a failure gives "/etc/os-release is missing or unreadable", then `parse::os_release::parse`, whose error reason goes through unchanged, as for the other parsers: the parser's reasons already start with "/etc/os-release: ", so the line reads `cannot read os_release: /etc/os-release: no ID line`, with the prefix once.
    *   `ssh_password_login`: `sshd -T` (exit other than 0: "sshd -T failed"), `parse::sshd::effective` (error: the shell's "sshd -T printed no single ..." line), `password || (kbd_interactive && use_pam)` of `Effective` (the shell's `yes *` and `no yes yes` triples) gives `enabled` with no file read, as the shell's two early returns do. Only the other triples go on to `parse::sshd::match_flags` over `/etc/ssh/sshd_config` (a `read_config` failure on that file gives "an sshd configuration file cannot be read", as `ssh_scan "$sshd_config" 0` runs the same `[ -f ] && [ -r ]` check on it), then `password_login`. The `expand` closure calls `glob`, skips a path for which `exists_or_link` is false, and returns the `read_config` texts of the matches (a failure: "an sshd configuration file cannot be read"). Accepted change: the closure reads every match of a pattern before `scan` sees the first one, and `scan` checks the depth after the read, while `ssh_scan` checks the depth first and then reads and scans one file at a time. So when one configuration error and one unreadable file both apply, the Rust helper can give the read reason where the shell gives the other one ("an sshd configuration line has an unexpected form", "Include lines nest too deep"). Both exit 1 with a `cannot read ssh_password_login` line. A lazy callback in `crates/protocol` is a follow-up.
    *   `account_state`: `getent passwd <name>` exit 0 goes on, exit 2 gives `absent`, else "getent failed". Then `passwd -S <name>` ("passwd -S failed"), `status_letter` ("passwd -S printed an unexpected form"), `getent shadow <name>` and `expiry` (a non-zero exit of `getent shadow` or an `expiry` error: "cannot read the expiry date", as `account_expiry` returns 1), today as `SystemTime::now()` since the epoch divided by 86400 (a time before the epoch: "date failed"), then `account_state`.
    *   `package_version`: `dpkg-query` with the three words `-W`, `-f=${db:Status-Status} ${Version}` followed by a newline character, and `<name>`, exit 1 gives `not-installed`, another non-zero exit "dpkg-query failed", then `package_version` with the shell's two reasons.
    *   `listening`: `ss -Hltn` ("ss failed"), `parse::ss::listening` ("ss printed a local address of an unexpected form"), `not-listening` and `local-only` printed, `NonLocal` goes on to `nft list ruleset` ("nft list ruleset failed") and `parse::nft::firewall` ("nft printed a ruleset of an unexpected form"), printed as `non-local firewall=<name>`.
    *   `helper_checksum`: `open_no_follow("/usr/local/sbin/seawall-helper")`, read and hash with `sha2` (the bytes stream through `Sha256::update`, no size limit as `sha256sum`), lower-case hex of 64 characters. Any failure gives "sha256sum failed", the shell's reason.
    *   `pending`: `plan_dirs("/var/lib/seawall-target")`, the names that pass `valid_plan_id` (a folder whose entries cannot be read gives no names, as the shell's glob of it matches nothing, and an entry that cannot be checked or whose name is not UTF-8 is skipped, as `[ -d ]` and `valid_plan_id` skip it), then `systemctl list-units --all --plain --no-legend --no-pager --type=timer seawall-reverse-*.timer` ("systemctl list-units failed"), per line the first of fields 1 and 2 that ends in `.timer`, kept when it is `seawall-reverse-<id>.timer` with a valid id. The ids are sorted in byte order without duplicates (`sort -u` under `LC_ALL=C`), one per line, or `none`.
    *   Every value passes `Fact::can_print` and `Fact::max_output` before it is printed. A value that fails gives "the value has an unexpected form" (exit 1), where the shell's `run_fact` gave "a command failed" for an empty value.
*   **The `Cargo.toml` profile.** `[profile.helper]` with `inherits = "release"`, `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` and `debug = false`: the task names four keys, and "Reproducible builds" names all seven, which the trial build of [check-library-answers.md](../../check-library-answers.md) used. `members` adds `crates/helper`.
*   **`crates/helper/Cargo.toml`.** Package `helper`, `publish = false`, the workspace's edition, license and `rust-version`, `[lib]` and `[[bin]] name = "seawall-helper"`. Dependencies: `protocol = { path = "../protocol" }`, `sha2 = "0.11.3"` (the workspace's version), and `rustix` with `default-features = false` and the features `fs`, `process`, `system` and `std` as the task names them, under `[target.'cfg(target_os = "linux")'.dependencies]` so macOS builds without it. The version is the newest stable release on crates.io on the day of the change (1.1.6 on 2026-12-19, rechecked at the implementation, rule 20).
*   **Tests.**
    *   `crates/helper/tests/refused_input.rs`, every host: each refused case of `helper/tests/refused_input.sh` that has no write mode (the five mode cases, the `inspect` lines of the metacharacter loop and its first line, `refused "$(m apply)" "$ssh_step" p1` (a mode refusal, "unknown mode"), each with all ten metacharacters and the leading `-`, and "The inspect refusals stay"), run on `parse_args`: each returns `Err` with the shell's reason. `apply`, `confirm` and `reverse` with valid words return the "this build has no write modes" refusal. The accepted cases (each fact with a valid argument, `account_state` of each `ACCOUNTS` name, `listening 1` and `65535`) return `Ok`. A case count at the end catches a dropped case.
    *   `crates/helper/tests/dependencies.rs`, `#![cfg(target_os = "linux")]`: runs `cargo metadata --format-version 1 --locked --no-deps` with `env!("CARGO")`, so nothing is downloaded, and reads `packages[].dependencies` (each with its `kind` and `target`) of package `helper`. It fails when `helper` has a direct dependency of any kind outside `protocol`, `rustix`, `sha2` and `ed25519-dalek`.
    *   Unit tests in `inspect.rs` with the fake host: per fact, the value on the range fixtures of `crates/protocol/tests/fixtures/`, each exit code branch (`getent` 2, `dpkg-query` 1, a signal, a missing program), each `cannot` reason, the triple `no yes yes` with a host whose `read_config` fails (gives `enabled`), the `Include` glob, the missing and dangling include and an unreadable `/etc/ssh/sshd_config`, the `os_release` reason that is exactly `/etc/os-release: no ID line` (so a doubled prefix fails), the `pending` merge and order, and the value check. Unit tests in `fsops.rs` on a temporary folder: `glob` (each metacharacter, an unterminated `[abc`, a leading dot, byte order, no match), `read_config` through a link, `open_no_follow` refusing a link and a folder, `plan_dirs`. Unit tests in `lib.rs` for the `ArgError` to reason mapping.
    *   Local runs on the macOS build machine: `cargo test -p helper`, `cargo clippy -p helper --all-targets -- -D warnings`, and `cargo clippy -p helper --all-targets --target x86_64-unknown-linux-musl -- -D warnings` with the target installed by `rustup target add` on the build machine only (no change to `rust-toolchain.toml`, which task 7 changes). The Linux-only tests run in the `ci` job of the pull request. The builder runs them before the diff review in a Linux container when one is available, else from the pull request's `ci` run, and records which.
*   **HS1.** `helper/SHA256SUMS` does not exist until task 7 creates it, so this task changes no checksum file. **AN1.** No assumption is settled here: A6, A7 and A14 are recorded, and A10 (`ioprio_set`) is CL4's. **MS1.** `MILESTONE` stays 0: CL0's pass condition is not met.
*   **Out of scope.** The write modes, `write.rs` and `tests/binary.rs` (task 6), `xtask`, the musl targets in `rust-toolchain.toml` and `helper/SHA256SUMS` (task 7), any use of the binary by the gateway, the executor or the range, `helper/README.md`, `helper/install.md`, `docs/threat-model.md` and `scripts/check.sh` (task 8). The follow-ups of TEST-2357 on `ss` and `nft` stay where they are: this task calls the parsers and does not change them.

## Targets

- [x] [Cargo.toml](../../../Cargo.toml): `members` adds `crates/helper`, and `[profile.helper]` as "Decisions" says.
- [x] [Cargo.lock](../../../Cargo.lock): `helper`, `rustix` and what it pulls, by `cargo` only.
- [x] `crates/helper/Cargo.toml` (Create): as "Decisions" says.
- [x] `crates/helper/src/lib.rs` (Create): `Command`, `Refusal`, `parse_args`, the Linux-only modules.
- [x] `crates/helper/src/main.rs` (Create): the thin binary and the off-Linux line.
- [x] `crates/helper/src/inspect.rs` (Create): `Host`, the 7 facts, their unit tests.
- [x] `crates/helper/src/fsops.rs` (Create): `read_config`, `glob`, `open_no_follow`, `plan_dirs`, their unit tests.
- [x] `crates/helper/src/run.rs` (Create): `run` and `Output`.
- [x] [crates/protocol/src/tables.rs](../../../crates/protocol/src/tables.rs) (Modify): `Program` with `name()` and `path()`, and its test, after the paths are verified.
- [x] `crates/helper/tests/refused_input.rs` (Create): the refused and accepted `inspect` cases.
- [x] `crates/helper/tests/dependencies.rs` (Create): the allowed direct dependencies.
- [x] [deny.toml](../../../deny.toml): no change unless `cargo deny check` reports one, such as a duplicate version that `rustix` pulls. Any change gets a reason in its comment and a row in [docs/dependencies.md](../../dependencies.md) "Older versions that a library pulls".
- [x] [docs/dependencies.md](../../dependencies.md) (Modify): a `rustix` row (version, features, used by `helper`, license, newest release), `helper` in the "Used by" of `sha2`, the check date. The opening sentence says that [check_library.md](../../designs/check_library.md) "Decisions" ("Helper dependencies") and "Code rules" give the reason for the helper's libraries.
- [x] `crates/helper/README.md` (Create): what the crate holds, that it is the read side of the Rust port and not yet installed (the shell helper is), the modules, the Linux-only rule, how to run its tests (DOC1).
- [x] [crates/README.md](../../../crates/README.md) (Modify): the `helper/` row, and "six crates" becomes "seven" (DOC1, a new crate).
- [x] [llms.txt](../../../llms.txt) (Modify): "its six crates" becomes "its seven crates", and a line for `crates/helper/README.md` (DOC1).
- [x] [crates/protocol/README.md](../../../crates/protocol/README.md) (Modify): the program table in the list of `tables.rs`, and the sentence on task 5 says that the helper uses the crate.
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): "The Rust helper", "Code rules", the off-Linux sentence says `seawall-helper: Linux only` and exit 64, as "Interfaces" does, and the list of programs adds `dpkg-query`, which the read side runs.
- [x] Writing audit (rule 18) of `crates/helper/README.md`, `crates/README.md`, `crates/protocol/README.md` and `docs/dependencies.md`, recorded under "## Writing audit": the skills better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one runs, one record per document and skill.
- [x] Targeted checks while iterating, then `scripts/check.sh` once before the diff review.

## Program paths

Checked on 2026-12-19 in the file lists of packages.debian.org (trixie, amd64) and packages.ubuntu.com (noble, amd64):

| Program | Package | Debian 13 | Ubuntu 24.04 |
| --- | --- | --- | --- |
| `sshd` | `openssh-server` | `/usr/sbin/sshd` | `/usr/sbin/sshd` |
| `systemctl` | `systemd` | `/usr/bin/systemctl` | `/usr/bin/systemctl` |
| `ss` | `iproute2` | `/usr/bin/ss` | `/bin/ss`, which is `/usr/bin/ss` on merged-`/usr` |
| `nft` | `nftables` | `/usr/sbin/nft` | `/usr/sbin/nft` |
| `passwd` | `passwd` | `/usr/bin/passwd` | `/usr/bin/passwd` |
| `dpkg-query` | `dpkg` | `/usr/bin/dpkg-query` | `/usr/bin/dpkg-query` |
| `getent` | `libc-bin` | `/usr/bin/getent` | `/usr/bin/getent` |

## Linux test run

Before the diff review, `cargo test -p helper --locked` (30 unit tests, `dependencies.rs`, `refused_input.rs`) and `cargo clippy -p helper --all-targets --locked -- -D warnings` passed in a Linux container (`rust:1.100.1`, Debian). The `helper` profile build there gave the same values, reasons and exit codes as `sh helper/seawall-helper` for each fact and for `inspect` with no fact. `apply x` differs on purpose: "this build has no write modes".

## Deferred empirical tests

*   The Linux-only tests (`inspect.rs`, `fsops.rs`, `dependencies.rs`) cannot run on the macOS build machine. They run in the `ci` job of the pull request, or earlier in a Linux container (see "Tests").
*   The binary itself on a range machine, with real `sshd`, `ss`, `nft` and `dpkg-query`, is task 6's `binary.rs` and task 8's range run. This task tests the fact logic on the captured range outputs of task 3.

## Unverified blind-spot risks

*   A program path that differs on one distribution gives "… failed" on that target. The `[⚠️ UNVERIFIED]` check of "The program table" covers it before the code is written.
*   `openat2` needs Linux 5.6. Both target kernels (Debian 13, Ubuntu 24.04) are newer, and the design names `openat2` for the helper.

## Pre-review exclusions

*   The `ss` empty-output and `nft` walk follow-ups of TEST-2357 (its `followups.md`) are parser changes, outside this task.
*   Write modes, `binary.rs`, `xtask` and the switch: tasks 6 to 8.

## Writing audit

*   `crates/helper/README.md` (new). better-writing: two findings. A 30-word sentence on the shared interface was split in two. "The shell helper's `sha256sum` followed the link" was put in the present tense, as the shell helper is still in use. no-ai-slop (detect, then edit): no finding. humanizer: no finding.
*   `crates/README.md` (a row and "seven crates"). better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   `crates/protocol/README.md` (the task 5 sentence and `tables.rs`). better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   `docs/dependencies.md` (the opening sentence, the `rustix` row, `helper` for `sha2`). better-writing: one finding. The 24-word sentence on the helper's reasons was split in two. no-ai-slop: no finding. humanizer: no finding.
*   Code-review fixes, `crates/helper/README.md` (the `rustix` bullet now names `std::fs::File` and `std::fs::read_dir`). better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   Code-review fixes, `docs/dependencies.md` (`open` in the `rustix` row). better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.


Spec review: required

## Code-review fixes

*   [x] 5. `Scratch::new` in `crates/helper/src/fsops.rs` canonicalizes `std::env::temp_dir()`, so the `open_no_follow` test passes under a symlinked temporary folder.
*   [x] 6. The module comment of `crates/helper/src/fsops.rs` and the `rustix` bullet of `crates/helper/README.md` say that opens and `stat` go through `rustix`, reads through `std::fs::File` and folder listing through `std::fs::read_dir`.
*   [x] 7. `docs/dependencies.md`: the `rustix` row names `open`.

## Handoff

*   Step done: triage of diff review round 2 (fix-diff), Final verdict: LGTM, one P3 to followups.md.
*   Last reviewed head: c01d2d7900a35fa66f0f0699319be8cc1d0fb99e.
*   Next: the next runner step after a passed fix-diff round (code-review tail).
*   Read: diff-review.md "## Round 2 (fix-diff)", code-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
