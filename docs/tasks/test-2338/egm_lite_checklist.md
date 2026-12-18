# Checklist: M1-B check library: the four check files

Macro task: 01a28990-2e9c-71e9-9ac2-2ffd7b612954
Task id: test-2338
Branch: task/test-2338
Review baseline: 1292d78d67a52db15a92acfd8b92fb9ec8c8e63b
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "The helper" (the `inspect` form, the argument rules and the exit codes), "Closed lists" (the Facts bullet), "Check files", "Test range" and "Detailed Implementation Plan", "2. `helper/` (M0)" and "4. `crates/checks/` and `checks-library/` (M1)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 6 (Updating from main, for the overlap with TEST-2335), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit)

## Goal

Write the four check files of "Check files" in `checks-library/`, with a README, and a test that loads each file through `crates/checks` and holds its lists to what `range/README.md` plants.

The owner decision of 2026-12-18 adds scope: one fixed version per distribution for package checks. The range plants `libde265-0` at `1.0.15-1+deb13u2` on Debian 13 (fixed `1.1.3-0+deb13u1`) and at `1.0.15-1build3` on Ubuntu 24.04 (fixed `1.0.15-1ubuntu0.2`), and `1.0.15-1ubuntu0.2` sorts below `1.0.15-1+deb13u2`, so one fixed version cannot serve both. The helper gets a seventh read-only fact, `os_release`, and `detect.below` holds a fixed version per distribution.

## Dependency

M1-A (TEST-2337, the `crates/checks` crate) merged to `main` as 1292d78, the review baseline, where the branch starts. TEST-2335 also changes `helper/seawall-helper` and is not on `main`. It is not a dependency: whichever of the two merges second rebases (rule 6).

## The new fact `os_release`

*   Form: `inspect os_release`, no argument. An argument is refused with exit 64 ("os_release takes no argument"), before any command runs, as for `helper_checksum`.
*   Value: one line `<id> <version>`, the values of `ID` and `VERSION_ID` of `/etc/os-release`, for example `debian 13` or `ubuntu 24.04`. One pair of matching double or single quotes around a value is removed. Each part must match `^[a-z0-9._-]+$`, the character set of os-release(5) for both keys.
*   Exit 1, with one reason line on stderr and nothing on stdout, when the helper cannot read the fact: `/etc/os-release` is missing or unreadable, `ID` or `VERSION_ID` is missing or appears more than once, or a value breaks the form. Debian testing and unstable have no `VERSION_ID`, so they exit 1. The helper never guesses.
*   It reads only `/etc/os-release`. It does not fall back to `/usr/lib/os-release` as os-release(5) allows: on Debian and Ubuntu `/etc/os-release` is a link to that file. The design and `helper/install.md` say so.
*   The awk program matches each key whole (`ID` and `VERSION_ID`, never `ID_LIKE` or another key), skips comment lines and blank lines, and uses POSIX awk only: no `gensub`, no regex intervals `{n}` and no `gawk` extension, so that `mawk` on the targets and BSD `awk` on a macOS build machine run the same parser.
*   It reads one file with shell built-ins and `awk`, as the other facts do: it writes no file, creates no temporary file and starts no long-running process. The path is a variable at the top of the script (`os_release_file=/etc/os-release`), like `sshd_config`, so that the shell test can run a copy against fixture files.
*   In `crates/checks` it is `Fact::OsRelease`, with no argument. A value it can print is two parts of the form above separated by one space. A check file can name it in `detect.fact` like any fact of "Closed lists", with an exact `detect.finding` of that form.

## The `package_version` format

`detect.below` becomes a table from package name to a table from distribution to fixed version:

```toml example
id = "package-below-fixed"
class = "human-only"

[detect]
fact = "package_version"

[detect.below.libde265-0]
"debian 13" = "1.1.3-0+deb13u1"
"ubuntu 24.04" = "1.0.15-1ubuntu0.2"
```

*   A distribution key is a value that `os_release` can print: `<id> <version>`. The key holds the version too, because a fixed version belongs to one release: a Debian 12 target compared with the `+deb13u1` version gives a false finding. This reads "a fixed version per distribution id" of the owner decision as the id and version that `os_release` reports.
*   Each package has 1 to 64 distribution entries, and the table 1 to 64 packages. A bad distribution key, an empty package table and a fixed version that is not a Debian version are refused with `FormatError::BadFixedVersion`, with a message that names the key. The old flat form (`below = { pkg = "version" }`) is refused the same way.
*   `State::CheckFailed` carries a reason, a new public enum `CheckFailed` with `as_str` (`read_failed`, `unexpected_value`, `argument_not_in_file`, `no_distribution`, `unknown_distribution`) and a `Display` text. `State::as_str` still gives `check_failed`.
*   Shapes: `State::CheckFailed(CheckFailed)`. `CheckFailed::UnknownDistribution { distribution: String, package: String }` carries the names its text gives, and the other reasons are unit variants. `CheckFailed` and `State` derive `Debug, Clone, PartialEq, Eq` and no longer `Copy`. `State::as_str` and `CheckFailed::as_str` take `&self`, and the `state(..) == State::...` comparisons in `format_tests.rs` compare against owned values.
*   `CheckFile::state` takes a new first parameter `os_release: Option<Result<&str, ReadFailed>>`, the read of `os_release` on the same target. Files of other facts ignore it. For `package_version`:
    *   `None`, `Some(Err(ReadFailed))` or a value that `os_release` cannot print gives `CheckFailed(NoDistribution)`.
    *   A valid value with no entry for the package gives `CheckFailed(UnknownDistribution)`, whose text names the distribution and the package. It is never `Clean`.
    *   Otherwise the comparison of M1-A: below the fixed version of that distribution is `Finding`, equal or above is `Clean`, and `not-installed` is `Clean`.

## Change targets

- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify, and the header comment stays as it is because it names no fact): `fact_os_release`, an `(os_release)` arm in the `case $fact in` block of `run_fact()`, `os_release` in the no-argument arm of `inspect()`, the variable `os_release_file`, and the header comment where it names the facts. Inspect-only: no change to `apply`, `confirm`, `reverse` or `read_fact`.
- [x] [helper/tests/refused_input.sh](../../../helper/tests/refused_input.sh) (modify): `refused inspect os_release extra`, `refused inspect os_release "$(m x)"` in the metacharacter loop, and `accepted inspect os_release` (exit 1 or 0 on the build machine, never 64).
- [x] scripts/tests/test_helper_os_release.sh (create): runs a copy of the helper with `os_release_file` pointed at fixture files in a temporary folder that the test removes. The Debian 13 and Ubuntu 24.04 fixtures are verbatim copies of `/etc/os-release` of the `debian:trixie` and `ubuntu:24.04` images (with `ID_LIKE`, `VERSION_CODENAME`, `PRETTY_NAME` and `HOME_URL`), with one comment line and one blank line added. Cases: the Debian 13 fixture gives `debian 13`, the Ubuntu 24.04 fixture gives `ubuntu 24.04`, a file with `ID_LIKE` before `ID` gives the `ID` value, unquoted values, and exit 1 with one stderr line and empty stdout for a missing file, a missing `VERSION_ID`, a repeated `ID`, an upper-case value and a value with a blank. `scripts/check.sh` runs it in its shell-tests step. Shellcheck-clean.
- [x] [crates/checks/src/lib.rs](../../../crates/checks/src/lib.rs) (modify): `os_release` appended to `FACTS` and `Fact`, the new `below` form, `CheckFailed` and the new `state` signature above, with unit tests for the distribution key form.
- [x] [crates/checks/tests/format_tests.rs](../../../crates/checks/tests/format_tests.rs) (modify): the `PACKAGE` sample and every `state` call in the new form, and new cases: the flat `below` form, a bad distribution key and an empty package table are refused. States: `os_release` missing, failed and of a bad form give `CheckFailed(NoDistribution)`, a valid unknown distribution gives `CheckFailed(UnknownDistribution)`, and each existing `CheckFailed` assertion names its reason. A human-only file with `detect.fact = "os_release"` loads, an argument on it is refused, and its states follow the exact value. The one-list tests pass with seven facts.
- [x] crates/checks/tests/library_tests.rs (create): loads every `*.toml` file of `checks-library/` with `load`, and asserts:
    *   There are exactly four, with the ids of the four rows of the "Check files" table. Each matches its row: class, fix step and health types, and `detect.fact` and `detect.finding` of the "Finding when" column (`ssh_password_login` `enabled`, `account_state` `unlocked`, `listening` `non-local firewall=allowed`, `package_version`).
    *   `default-account-unlocked` lists exactly `ACCOUNTS`, which holds `guest`. `management-port-public` lists exactly `8080`. `package-below-fixed` lists exactly `libde265-0`, with the entries `debian 13` and `ubuntu 24.04`.
    *   For each `[image.*]` table of `range/machines.toml`, read with the `toml` crate: `planted_package` is the one package of `package-below-fixed`, and its fixed version for that image's distribution (`debian` to `debian 13`, `ubuntu` to `ubuntu 24.04`, a map in the test with a comment) equals `fixed_version`. `planted_version` gives `Finding` and `fixed_version` `Clean`.
    *   With the values of the table "What is planted where" of `range/README.md`, each file gives `Finding` for the planted value and `Clean` for the clean value: `enabled`/`disabled`, `guest` `unlocked`/`absent`, `8080` `non-local firewall=allowed`/`not-listening`.
    *   Each reversible file builds a plan with the step words of the `apply` command form.
- [x] checks-library/ssh-password-login.toml (create): reversible, `detect.fact = "ssh_password_login"`, finding `enabled`, fix `ssh_disable_password_login`, health `["ssh_reconnect"]`.
- [x] checks-library/default-account-unlocked.toml (create): reversible, `account_state` with the seven accounts of "Closed lists" as arguments, finding `unlocked`, fix `account_lock`, health `["ssh_reconnect"]`.
- [x] checks-library/management-port-public.toml (create): reversible, `listening` with the argument `8080`, finding `non-local firewall=allowed`, fix `firewall_restrict_port` with `allowed = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"` (the private ranges), health `["ssh_reconnect", "tcp_connect"]`. Port 22 stays out: it listens on every range machine, so it makes the clean machines a finding.
- [x] checks-library/package-below-fixed.toml (create): human-only, `package_version` with `libde265-0` and the Debian 13 and Ubuntu 24.04 fixed versions of `range/machines.toml`.
- [x] checks-library/README.md (create, rule 18): what the folder holds, one line per file (what it finds, its class, and what the range plants for it), where the format is ("Check files" of the design and `crates/checks/README.md`), and the test command `cargo test -p checks --locked`.
- [x] [crates/gateway/src/read.rs](../../../crates/gateway/src/read.rs) (modify): `os_release` appended to `FACTS` and to the no-argument arm of `command()`, and the test `each_fact_with_and_without_its_argument` updated to seven facts. The one-list test of `crates/checks` requires this. No other gateway change.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "Closed lists", the Facts bullet: `os_release` with its value and that the helper reads only `/etc/os-release`, written so that the one-list test still extracts the names. "Check files": the `detect.below` bullet in the new form, the reasons of `check_failed` for an unread or unknown distribution, and the `package-below-fixed.toml` row "below its fixed version for the target's distribution". "4.": `checks-library/README.md` and `crates/checks/tests/library_tests.rs`. "2. `helper/`": `scripts/tests/test_helper_os_release.sh`. No other section changes.
- [x] [helper/install.md](../../../helper/install.md) (modify, rule 18): an `os_release` row in the fact table, which says that the helper reads only `/etc/os-release`, with no fallback to `/usr/lib/os-release`.
- [x] [helper/README.md](../../../helper/README.md) (modify, rule 18): one line in "Test" that names `scripts/tests/test_helper_os_release.sh` and how to run it.
- [x] [crates/checks/README.md](../../../crates/checks/README.md) (modify, rule 18): `tests/library_tests.rs` and `checks-library/` in "Files", and the distribution of package checks. The missing line break between the two "Files" bullets is fixed while the section is edited.
- [x] [docs/agents.md](../../agents.md) (check, rule 18): it names no fact list today (only the reason `invalid_fact`). Edit it only if exec finds a list of facts in it. Exec found none: unchanged.
- [x] [llms.txt](../../../llms.txt) (modify, rule 18): a line for `checks-library/README.md`.
- [x] Section "Writing audit" of this checklist (fill during exec): `checks-library/README.md`, `helper/install.md`, `helper/README.md`, `crates/checks/README.md`, `llms.txt` and `docs/agents.md` if it changes are user-facing, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill.
- [x] Run `cargo fmt --all --check`, `cargo clippy -p checks -p gateway --all-targets --locked -- -D warnings`, `cargo test -p checks -p gateway --locked`, `shellcheck helper/seawall-helper helper/tests/refused_input.sh scripts/tests/test_helper_os_release.sh`, `bash helper/tests/refused_input.sh`, `bash scripts/tests/test_helper_os_release.sh` and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Writing audit

Each changed user-facing document ran better-writing, no-ai-slop (detect, then edit) and humanizer, in that order.

*   `checks-library/README.md`: better-writing: one wording finding, the `management-port-public` line said "open to every address with no firewall rule", which is not the finding of the file. Changed to "listening on a non-local address while the firewall allows it". no-ai-slop: no finding. humanizer: no finding.
*   `helper/install.md` (the `os_release` row): better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   `helper/README.md` (the `os_release` test paragraph): better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   `crates/checks/README.md`: better-writing: no finding. no-ai-slop: one summary-recap ending in "Package checks", "A package check never gives `clean` without a fixed version for the target.", which repeated the two sentences before it. Removed. humanizer: no finding.
*   `llms.txt`: better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   `docs/agents.md`: not changed, so not audited.

## Test plan

*   `cargo test -p checks --locked`: the unit tests, `tests/format_tests.rs` and `tests/library_tests.rs` above.
*   `cargo test -p gateway --locked`: `read.rs` with seven facts.
*   `bash scripts/tests/test_helper_os_release.sh`: the parser of `os_release` against fixture files.
*   `bash helper/tests/refused_input.sh`: the new refusals and the accepted read.
*   The real files: `sh helper/seawall-helper inspect os_release` as a normal user in `debian:trixie` and `ubuntu:24.04` containers (`docker run --rm -v` of the helper, read-only), expected `debian 13` and `ubuntu 24.04`, recorded here during exec. [⏳ ACK] Exec result: `debian 13` (exit 0) in `debian:trixie` (awk is mawk, `/etc/os-release` links to `../usr/lib/os-release`) and `ubuntu 24.04` (exit 0) in `ubuntu:24.04`, as user 65534 with the helper mounted read-only. `scripts/tests/test_helper_os_release.sh` also passed in `debian:trixie` (mawk) and on macOS (BSD awk). The container `/etc/os-release` is the one of the distribution's base files, the same package that the cloud images ship. The M1 range run, a later task, reads it on the range machines.

## Pre-review exclusions

*   The gateway does not read `os_release` or run check files in this task: `crates/gateway/src/check_flow.rs` is the M1 gateway task, which passes the `os_release` read to `CheckFile::state`.
*   No range run here: the range runs of the four check files are the M1 range task.
*   `docs/m0-answers.md` lists the commands of the six facts as answered in M0. It is a record of M0 and stays as it is.
*   `management-port-public` lists only the planted port `8080`, and `package-below-fixed` only the planted package, as the acceptance criterion asks. More ports and packages are a later library change.
*   No new dependency: `toml` and `serde` are already dependencies of `crates/checks`, and the library test uses them.

Spec review: required

## Code-review fixes

*   Finding 1 (docs/designs/seawall.md): "Check files" now names the reasons `read_failed`, `unexpected_value` and `argument_not_in_file`, and the `check_failed` bullet of `scope_check` lists the five reasons of a check file's state.
*   Finding 3 (scripts/tests/test_helper_os_release.sh): after the sed, a grep checks that the copy has the line `os_release_file=$scratch/os-release` and fails with a clear message when it does not.
*   Finding 2 went to followups.md in the triage.

## Handoff

*   Step done: code-review fixes, findings 1 and 3 fixed (see "## Code-review fixes"), finding 2 in followups.md.
*   Head: the code-review fixes commit (`git log -1` on task/test-2338).
*   Next step: diff review round 2 of `git diff ce96045660c3449a3f5a7f41ef3b510d896ea91d`.
*   Files to read: docs/tasks/test-2338/code-review.md, docs/designs/seawall.md, scripts/tests/test_helper_os_release.sh.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
