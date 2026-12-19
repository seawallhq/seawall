# Checklist: crates/protocol with the first slice's lists (CL0 task 2)

Macro task: 01a28b86-ce98-7088-81cc-efbc1eef3251
Task id: test-2356
Branch: task/test-2356
Review baseline: 5ab8f82f7d8bf678006a76d65e78ddbf18f63dc9
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, MS1, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined" (the rows of `HelperSums` and of `protocol::MILESTONE` and `args.rs`), "CL0 Rust helper" ("Interfaces": `sums.rs`, `args.rs`, `tables.rs`, "Tasks." task 2, and tasks 4, 5 and 7 for what this task leaves to them), "The Rust helper" ("Crates", "Same interface", "Code rules": `#![forbid(unsafe_code)]`, the musl targets of `deny.toml`, "`helper/SHA256SUMS`"), "Step types" ("Staging": `IMPLEMENTED_STEPS`), [seawall.md](../../designs/seawall.md) "Closed lists", "Check files" and the helper's parameter rules and exit codes above "Closed lists"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (cargo fmt, clippy, test and deny run on the new crate, and the change is heavy for the integration check), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-A, TEST-2355, is on `main` at 5ab8f82), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: `sha2`)

## Goal

Add the library crate `crates/protocol` (package `protocol`, `publish = false`) with the first slice's closed lists, argument forms, exit codes, Debian version order and the `HelperSums` parser, as CL0 task 2 of the design gives them. Nothing uses the crate yet: `crates/checks`, the gateway and the executor switch to it in task 4, and the helper in task 5. Every list here is a copy of the first slice's, with the same values and order.

## Dependency

M3-A (TEST-2355, CL0 task 1) is on `main` at 5ab8f82, the review baseline: `docs/check-library-answers.md` exists. The branch starts at 5ab8f82. No code of an unmerged task is needed.

## Decisions

*   **Sources.** Each item is copied from the code that holds it on `main`, with its doc comment, and gets `pub` (the `debver.rs` bullet names the one later change): `FACTS`, `STEP_TYPES`, `HEALTH_TYPES`, `ACCOUNTS`, `NEVER_LOCKED`, `LISTENING_VALUES`, `valid_account_name`, `valid_port`, `valid_package_name`, `valid_distribution`, `valid_ipv4_entry`, `valid_ipv6_entry`, `valid_addresses` and the five Debian version functions from `crates/checks/src/lib.rs`. `valid_plan_id` from `crates/executor/src/main.rs`, which has the helper's form (the `crates/checks` copy accepts a leading digit). The guard delay range 30 to 3600 from `crates/executor/src/main.rs` and "Parameter rules" of seawall.md (no leading zero, as `helper/seawall-helper` `valid_delay` has it). The 64 KiB output limit from `crates/gateway/src/read.rs` `MAX_OUTPUT`. Nothing is deleted from the old places (task 4 does that, atomic).
*   **`lib.rs`.** `#![forbid(unsafe_code)]`, crate docs, the modules `facts`, `steps`, `tables`, `args`, `sums`, `debver`. `pub const MILESTONE: u8 = 0` (MS1). Exit codes as constants: `EXIT_OK = 0`, `EXIT_CANNOT = 1` (cannot read, or failed with the target as before), `EXIT_CHANGED = 2` (failed, target can be changed), `EXIT_REFUSED = 64`, each with the meaning of seawall.md in its doc comment. The plan id and guard delay forms as constants: `PLAN_ID_MAX_LEN = 64` and `GUARD_DELAY_SECONDS: RangeInclusive<u64> = 30..=3600`, which `args::valid_plan_id` and `args::valid_guard_delay` use, so each form has one definition. `MAX_OUTPUT = 64 * 1024` lives in `facts.rs` as the value of `max_output()`.
*   **`args.rs`.** `valid_account_name`, `valid_port`, `valid_package_name`, `valid_plan_id` (the helper's form `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, never a leading digit or `-`, so a guard delay never passes as a plan id), `valid_guard_delay(&str) -> bool` (the helper's word form: decimal, no leading zero, 30 to 3600), `valid_distribution` (the value form of `os_release`), and `valid_addresses` with its two entry helpers, because `StepType::words()` needs the full form of `firewall_restrict_port`'s second word. This is the full address form of `crates/checks`, stricter than the executor's character filter (`^[0-9a-f.:/,]{1,800}$`): task 4 makes the executor stricter. `pub enum ArgError { Count { expected: usize, got: usize }, Form { index: usize } }` with `Display` and `std::error::Error`. The message names the argument position and never echoes more than the fact's own word, so that a later stderr line stays one short line.
*   **`facts.rs`.** `pub enum Fact` with the 7 variants in the order of "Closed lists", `pub const FACTS: [&str; 7]` and `Fact::ALL`. `name() -> &'static str`, `from_name(&str) -> Option<Fact>`, `arguments() -> &'static [ArgForm]` with `pub enum ArgForm { AccountName, Port, PackageName }` (empty for the four facts without one), `value_form() -> ValueForm` with `pub enum ValueForm { OneOf(&'static [&'static str]), DebianVersionOrNotInstalled, Sha256Hex, PlanIdsOrNone, Distribution }`, `can_print(&str) -> bool` (the logic of `Fact::can_print` in `crates/checks`, driven by `value_form()`. `Fact::Pending.can_print` uses `args::valid_plan_id`, the helper's form, which is stricter than `crates/checks` today), `max_output() -> usize` (64 KiB for all 7), `check_arguments(&[&str]) -> Result<(), ArgError>` (count first, then each word's form).
*   **`steps.rs`.** `pub enum StepType` with the 3 variants, `pub const STEP_TYPES: [&str; 3]`, `StepType::ALL`, `pub const IMPLEMENTED_STEPS: &[StepType] = &[...]` (all three, the helper performs them today. A slice, so that CL3 to CL8 change only the list and never the type). `name()`, `from_name()`, `words() -> &'static [WordForm]` with `pub enum WordForm { LockableAccount, Port, Addresses }` (an account name in `ACCOUNTS` and not in `NEVER_LOCKED`, a port, the allowed addresses), `check_words(&[&str]) -> Result<(), ArgError>`, `health() -> &'static [HealthType]` (the health types that fit the step: `ssh_reconnect` for all three, and `tcp_connect` for `firewall_restrict_port` only, from "Check files" of seawall.md), `object() -> StepObject` with `pub enum StepObject { SshConfig, Account, Port }` (what the step changes: the SSH server setting, the account of word 1, the port of word 1), and `reachability_affecting() -> bool` (true for the two guarded steps). `pub enum HealthType { SshReconnect, TcpConnect }` with `name()`, `from_name()` and `pub const HEALTH_TYPES: [&str; 2]` also live here, because MS1 and task 4 need the health list in `crates/protocol` and task 2 names no other file for it.
*   **`tables.rs`.** `ACCOUNTS`, `NEVER_LOCKED` and `LISTENING_VALUES`, `pub`, same values and order.
*   **`sums.rs`.** As "Interfaces": `Arch { X86_64, Aarch64 }` (`Ord`, for the `BTreeMap` key), `HelperSums { current, previous }`, `HelperSums::parse(current, previous) -> Result<HelperSums, SumsError>`, `HelperSums::matches(&self, hex) -> SumMatch` (`Current(Arch)`, `Previous(Arch)`, `Unknown`, and current wins when both hold the hex). A line is `<64 lower-case hex>  seawall-helper-<x86_64 or aarch64>` ending in `\n`, `current` has exactly two lines, `x86_64` first and then `aarch64`. `previous` has no line or the same two lines in that order. Refused, with the line number in `SumsError`: a `current` that lacks either architecture, lines out of order, a `previous` with one line, a missing final newline, an empty line, upper-case or short hex, one space or a tab, an unknown name, an architecture twice in one file, trailing text. `matches` compares the lower-case hex exactly, so upper-case input is `Unknown`. `sha256_hex(&[u8]) -> String` (lower-case) is the one use of `sha2`, so the form that `matches` reads and the form the helper's `helper_checksum` and `xtask` print come from one function.
*   **`debver.rs`.** The five functions copied, all `pub`, with their doc comments. They are unchanged except that `valid_debian_version` refuses an epoch that is not all ASCII digits (code-review finding 2), so it is stricter than the copy in `crates/checks/src/lib.rs`.
*   **`Cargo.toml` of the crate.** `name = "protocol"`, `version = "0.1.0"`, `edition`, `license` and `rust-version` from the workspace, `publish = false`, one dependency `sha2 = "0.11.3"` (newest on 2026-12-19, `cargo search sha2`. The workspace already locks 0.11.3, so `Cargo.lock` only gains the `protocol` package).
*   **`deny.toml`.** `[graph] targets` adds `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, and the comment above `targets` gains one clause: the two musl targets are those of the static helper binary (check_library.md, "The Rust helper"), so that a later reader does not remove them as unused. When `cargo deny check` then reports a new duplicate or license for the musl targets, the builder records it and fixes it in `deny.toml` only.
*   **HS1.** `helper/SHA256SUMS` does not exist until task 7, so no checksum file changes.
*   **DOC1 and rule 18.** `crates/protocol/README.md` (new: what the crate holds, the files, the test command, that the users switch to it in tasks 4 and 5). `crates/README.md`: a table row for `protocol/` (Library, "The lists, forms and exit codes that the helper and the tool share", design section "The Rust helper" of check_library.md) and "five crates" becomes "six crates". `llms.txt`: "its five crates" becomes "its six crates", and a line for `crates/protocol/README.md` in the crate list, as DOC1 says for a new crate. `docs/dependencies.md`: the `sha2` row's "Used by" cell becomes "`evidence`, `gateway`, `protocol`, and `executor` for its tests", because `crates/protocol/Cargo.toml` names `sha2` directly (CL0 task 5 and CL1 task 2 update the page the same way). The "Checked on" line becomes the day of the change, after the newest release of each row is checked again that day with `cargo search`. `llms.txt` is not a Markdown file, so the writing audit covers the two README files and `docs/dependencies.md`.

## Change targets

- [x] `Cargo.toml` (modify): `members` adds `crates/protocol`, in alphabetical order.
- [x] `Cargo.lock` (modify): the `protocol` package, by `cargo build`.
- [x] `crates/protocol/Cargo.toml` (create): as the decisions say.
- [x] `crates/protocol/src/lib.rs` (create): modules, `MILESTONE`, exit codes, plan id and guard delay forms.
- [x] `crates/protocol/src/facts.rs` (create): `Fact`, `FACTS`, `ArgForm`, `ValueForm`, `MAX_OUTPUT`, with a `#[cfg(test)]` module for `can_print` and `value_form` of each fact.
- [x] `crates/protocol/src/steps.rs` (create): `StepType`, `STEP_TYPES`, `IMPLEMENTED_STEPS`, `WordForm`, `StepObject`, `HealthType`, `HEALTH_TYPES`, with a `#[cfg(test)]` module for `words`, `check_words`, `health`, `object`.
- [x] `crates/protocol/src/tables.rs` (create).
- [x] `crates/protocol/src/args.rs` (create).
- [x] `crates/protocol/src/sums.rs` (create).
- [x] `crates/protocol/src/debver.rs` (create).
- [x] `crates/protocol/tests/args_tests.rs` (create): each `valid_*` at its edges (empty, longest, one over, first character, leading zero, 0, 65535, 65536, 29, 30, 3600, 3601, `030`), `valid_plan_id` refusing `0abc`, `300` and `-a` and accepting `_a`, the address cases of `refused_address_lists` in `crates/checks`, and `Fact::check_arguments` with no, one and two words for each fact and a bad form.
- [x] `crates/protocol/tests/sums_tests.rs` (create): parse of the two-line file and of an empty `previous`, each refused form of the decisions (an empty, one-line or out-of-order `current` included), `matches` for current, previous, both, unknown and upper-case, and `sha256_hex` of `b"abc"` against the FIPS 180-2 value.
- [x] `crates/protocol/tests/debver_tests.rs` (create): the Debian version cases of `crates/checks` (valid and refused forms, epoch, `~`, letters before other characters, digit runs, revisions), plus a sort of a list against `dpkg --compare-versions` order taken from `deb-version(7)`.
- [x] `crates/protocol/README.md` (create), `crates/README.md` (modify), `llms.txt` (modify): as DOC1 above.
- [x] `docs/dependencies.md` (modify): as DOC1 above.
- [x] `deny.toml` (modify): the two musl targets and the comment clause.
- [x] Writing audit (rule 18) of `crates/protocol/README.md`, `crates/README.md` and `docs/dependencies.md`: better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full, each skill's fixes in before the next. Findings per document and skill under "## Writing audit".
- [x] Checks while iterating: `cargo fmt --all --check`, `cargo clippy -p protocol --all-targets --locked -- -D warnings`, `cargo test -p protocol --locked`, `cargo deny check`, `scripts/check_docs.py`. Before the diff review: `scripts/check.sh`.

## Test plan

*   `cargo test -p protocol --locked` passes, with the tests above.
*   A copy test: a unit test in `facts.rs` and `steps.rs` asserts each list's literal values and order against the first slice's (the same literals that `crates/checks`, `crates/gateway/src/read.rs` and `crates/executor/src/main.rs` hold), so a typo in the copy fails.
*   `cargo deny check` passes with the musl targets.
*   `cargo test --workspace --locked` still passes: no other crate changes.
*   `scripts/check_docs.py` passes for the two README files, `docs/dependencies.md` and `llms.txt`.
*   The change is heavy for `scripts/check-integration.sh`. The range runs unchanged, because no shipped binary changes.

## Pre-review exclusions

*   The users of the crate (`crates/checks`, gateway, executor), the deletion of the old copies and of the cross-copy tests: task 4. Task 4 also moves `crates/checks` to the helper's `valid_plan_id` form (no leading digit) and to the stricter epoch form of `valid_debian_version`, and the executor to the full `valid_addresses` form.
*   The parsers of the 7 facts (`parse/`): task 3.
*   `HelperSums` in `scope.rs` and the gate: task 8. `helper/SHA256SUMS`: task 7.
*   The new facts, step types and tables of check_library.md: CL2, CL3 and later. `one_list_matches_the_design` under MS1: task 4.
*   The external program table of "Code rules": task 5, with the helper that runs them.

Spec review: required

## Writing audit

*   `crates/protocol/README.md`, better-writing: the opening sentence that listed eight items ran past the 22-word limit for a concept page. Split it into two sentences. Every other sentence is within the limit.
*   `crates/protocol/README.md`, no-ai-slop: detect mode found no pattern. Edit: no change.
*   `crates/protocol/README.md`, humanizer: no finding.
*   `crates/README.md` (the `protocol/` row, "six crates"), better-writing: no finding. no-ai-slop: detect mode found no pattern, no change. humanizer: no finding.
*   `crates/README.md`, code-review fix 4 (the paragraph under the table now reads "The design sections are in docs/designs/seawall.md, except where a row links another design."), better-writing: concept class, 14 words, no mechanical or judgment finding. no-ai-slop: detect mode found no pattern, no change. humanizer: no finding, no change.
*   `docs/dependencies.md` (the "Checked on" date, the `sha2` "Used by" cell), better-writing: no finding. no-ai-slop: detect mode found no pattern, no change. humanizer: no finding.

## Code-review fixes

*   Finding 2, `crates/protocol/src/debver.rs`: the epoch of `valid_debian_version` must be all ASCII digits, so `+1:2.0-1` is refused. `tests/debver_tests.rs` adds `+1:2.0-1` to the refused cases.
*   Finding 3, `crates/protocol/src/args.rs`: `ArgError::Count` prints "argument" when one word is expected. `errors_name_the_position_only` expects "takes 1 argument, got 2". The entry is out of `followups.md`.
*   Finding 4, `crates/README.md`: the paragraph under the table reads "The design sections are in docs/designs/seawall.md, except where a row links another design." Writing audit entry updated. The entry is out of `followups.md`.
*   Finding 1 stays in `followups.md` (follow-up by the triage).

## Handoff

*   Step done: triage of diff review round 2 (fix-diff), LGTM. Its P3 is fixed in this checklist ("## Decisions", "## Pre-review exclusions").
*   Last reviewed head: b7a8b2d900c2fa50a26f2e802839a7cb3dc13426. Head: the commit "docs: triage of diff review round 2 (TEST-2356)" on task/test-2356.
*   Next: the code-review tail step.
*   Read: `diff-review.md` ("## Round 2 (fix-diff)"), `code-review.md`, this checklist.

## Known risks

*   No P0 or P1 is open after round 2. The round 2 P1 (`docs/dependencies.md` left out of date) is fixed in this checklist, in "DOC1 and rule 18" and "Change targets", but no third spec round reviewed the fix (rule 14). The diff reviewer checks that the `sha2` row lists `protocol` and that the page is in the writing audit.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
