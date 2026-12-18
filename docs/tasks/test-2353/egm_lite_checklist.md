# Checklist: split the command line's main.rs into modules

Macro task: 01a28b04-dab8-7315-8c30-49133aea3419
Task id: test-2353
Branch: task/test-2353
Review baseline: 52712fab4eaf93bc550238860ac9f2707b08fad4
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (the command line: its commands, limits, output and exit codes, which stay as they are) and "7. `crates/cli/` (M0 to M2)" in "Detailed Implementation Plan" (the file list of the crate)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2-E TEST-2348 is on `main` at 52712fa), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new dependency)

## Goal

Split [crates/cli/src/main.rs](../../../crates/cli/src/main.rs) (1681 lines) and `crates/cli/src/fix.rs` (880 lines, removed by this task) into modules before the next slices add about 30 commands. No change in behavior: every command, flag, text line, JSON field, exit code, timeout and limit stays as it is.

## Dependency

M2-E (TEST-2348, the command line's `fix`, `stop` and `resume`) is on `main` at 52712fa, the review baseline. The branch starts there. No code of an unmerged task is needed.

## Decisions

*   **A move only.** Code moves between files with its doc comments. The only edits to moved code are visibility (`pub(crate)` on items another module uses), `use` lines and module paths. No function changes its body, name or signature, except for the module path in a call. No constant changes its value. No new dependency, no new crate, no new public item: the crate is a binary, and every shared item is `pub(crate)` at most.
*   **Where each part goes.** From `main.rs` and `fix.rs` at the baseline:
    *   `main.rs` keeps the module comment (updated for the layout), the `mod` lines, the clap types (`Cli`, `Command`, `FixCommand`, `ScopeCommand`, `EvidenceCommand`), the defaults that clap uses (`DEFAULT_SOCKET`, `DEFAULT_RECORD`, `DEFAULT_ETC`, `DEFAULT_KEYS`, `DEFAULT_GATEWAY_USER`, `DEFAULT_EXECUTOR_USER`), `main` with the dispatch, and the exit-code mapping (`outcome.print` and `ExitCode::from(outcome.code)`). It keeps the parser unit tests. `DEFAULT_SOCKET` stays in `main.rs` with its line unchanged, because [scripts/tests/test_packaging.sh](../../../scripts/tests/test_packaging.sh) greps that exact line in `crates/cli/src/main.rs`.
    *   `gateway.rs`: the socket client. `WRITE_TIMEOUT`, `Limits`, `ask`, `Response`, `exchange`, the request builder `request` of `fix.rs`, and the response parsing that several commands share: `parse_gateway`, `parse_response`, `refusal`, `gateway_outcome`, `response_fingerprint`, `entries`, `str_of`, `with_reason`, `check_list`, `string_or_null` and `is_fingerprint`. `gateway_unreachable` comes from `ask` and stays there. Each command's own limits (`SCOPE_CHECK_LIMITS`, `CHECK_LIMITS`, the four of `fix.rs`) and its timeout hint move with the command.
    *   `output.rs`: `Outcome` with `success`, `failure`, `json_line` and `print`: the text and `--json` output and the fingerprint line.
    *   `record.rs`: the direct reads of the record: `RETRY_DELAY`, `record_reason`, `record_failure` and `verify_twice` with its retry. The other two retries (in `evidence_export` and `status`) stay in their commands and use `record::RETRY_DELAY`.
    *   `commands/mod.rs`: the `mod` lines of the command modules and a doc comment that lists them.
    *   `commands/init.rs`: `init` and its helpers (`Created`, `Owner`, `lookup_user`, `write_install`, `at`, `uuid_v4`, `create_dirs`, `create_dir`, `create_file`, `parent_of`, `sync_dir`), with the test `uuid_is_version_4`.
    *   `commands/scope.rs`: `scope check`: `SCOPE_CHECK_LIMITS`, `scope_check`, `scope_outcome` and `check_scope_item`, with the `scope_*` and `bad_scope_responses` tests.
    *   `commands/evidence.rs`: `evidence verify`, `evidence export` and `evidence anchor`: `evidence_verify`, `evidence_anchor`, `write_anchor`, `evidence_export`, `copy_and_verify` and `empty_dir`.
    *   `commands/check.rs`: `check`: `CHECK_LIMITS`, `check`, `check_outcome`, `check_line` and `check_check_item`, with the `check_*` and `bad_check_responses` tests. `commands/fix.rs` uses `check_line` and `check_check_item` from here, for the lines of `fix_plan`.
    *   `commands/status.rs`: `status`: `CheckState`, `Latest` and `status`, with the `status_*` tests and their helpers `record_line` and `checked`.
    *   `commands/fix.rs`: `fix plan`, `fix approve` and `fix reverse` from `fix.rs`: their limits and hints, the fix card, `Run` and the form checks, with every test of `fix.rs` except `stop_and_resume`.
    *   `commands/control.rs`: `stop` and `resume` from `fix.rs`: `CONTROL_LIMITS`, `stop`, `resume` and `control_outcome`, with the test `stop_and_resume`. `MAX_RESPONSE` and `REQUEST_HINT` stay in `commands/fix.rs` as `pub(crate)`, and `control.rs` uses `super::fix::{MAX_RESPONSE, REQUEST_HINT}`: no copy of a limit. The move check accepts that visibility edit. The test helper `bad_response` of `fix.rs`, which both test modules use, is copied into the test module of `control.rs` (five lines) rather than shared from non-test code.
    *   `src/fix.rs` is removed.
*   **Unit tests move with the code they test.** Each test module keeps its test names and assertions. A test helper used by tests in two modules goes with each (`bad_response` above, the `outcome` helper of `main.rs` where scope and check tests both use it, and the `FP` constant, copied into the test modules of `scope.rs`, `check.rs`, `status.rs`, `commands/fix.rs` and `control.rs`). The count of `#[test]` functions stays 35 (21 in `main.rs`, 14 in `fix.rs` at the baseline).
*   **Doc comments.** Each new module starts with a `//!` comment that says what it owns, in one to three sentences. The module comment of `main.rs` keeps the text on `--json`, the fingerprint line and the exit codes, and names the modules instead of "in `fix.rs`". The module comment of `fix.rs` is split between `commands/fix.rs` and `commands/control.rs`, each with its own exit-0 rule.
*   **Size.** No module above about 400 lines, counted with its tests. The expected sizes: `main.rs` about 390 (the clap types and the parser tests, recorded after the move, with a reason if over about 400), `init.rs` about 300, `gateway.rs` about 250, `status.rs` about 230, `evidence.rs` about 150, `scope.rs` and `check.rs` about 150 each, `output.rs` about 90, `record.rs` about 40, `control.rs` about 80. `commands/fix.rs` will be about 760 lines: about 380 lines of code (the fix card, three step types, two health types, the plan and run form checks) and about 380 lines of the tests that move with it. Its code alone is under 400. A split of the fix card from `fix approve` and `fix reverse` puts one command group in two files, against the file list of the task, so the file stays one module and the builder records its final line counts (code and tests) here after the move.
*   **Sizes after the move** (`wc -l`, tests included): `main.rs` 384, `gateway.rs` 226, `output.rs` 90, `record.rs` 38, `commands/mod.rs` 12, `init.rs` 312, `scope.rs` 177, `evidence.rs` 146, `check.rs` 181, `status.rs` 246, `control.rs` 105, `commands/fix.rs` 790: 402 lines of code (lines 1 to 402) and 388 lines of tests. `commands/fix.rs` is the one module over about 400 lines, for the reason in "Size".
*   **Move check, as built.** Each function, constant and type of `main.rs` and `fix.rs` at 52712fa appears in the new layout with the same text, once `pub(crate)`, the `commands::<group>::` paths of the dispatch and whitespace are ignored. Three items differ only by rustfmt line wrapping: `main` (the longer dispatch paths), `gateway_outcome` and `entries` (the longer signature with `pub(crate)`). The fields of `Outcome` and `Limits`, the methods of `Outcome`, and the types `Created` and `Owner` of `init.rs` (which `evidence export` uses through `create_dir`) are `pub(crate)`. The unit tests run are 35, with the same names, and `git diff 52712fa -- crates/cli/tests/ crates/cli/Cargo.toml Cargo.lock` is empty.
*   **Integration tests.** [crates/cli/tests/cli_tests.rs](../../../crates/cli/tests/cli_tests.rs) runs the `seawall` binary and is not changed at all: `git diff 52712fa -- crates/cli/tests/` is empty at the end.

## Change targets

- [x] [crates/cli/src/main.rs](../../../crates/cli/src/main.rs) (modify): keep the clap types, the defaults, `main` with the dispatch and the exit-code mapping, and the parser tests. Add `mod gateway; mod output; mod record; mod commands;`, and call the commands through `commands::<group>::<fn>`. Update the module comment for the layout.
- [x] `crates/cli/src/gateway.rs` (create): the socket client and the shared response parsing, as the decisions say.
- [x] `crates/cli/src/output.rs` (create): `Outcome` and its output.
- [x] `crates/cli/src/record.rs` (create): `RETRY_DELAY`, `record_reason`, `record_failure` and `verify_twice`.
- [x] `crates/cli/src/commands/mod.rs` (create): the command modules.
- [x] `crates/cli/src/commands/init.rs`, `scope.rs`, `evidence.rs`, `check.rs`, `status.rs` (create): moved from `main.rs` with their tests.
- [x] `crates/cli/src/commands/fix.rs` and `control.rs` (create): moved from `src/fix.rs` with their tests. `crates/cli/src/fix.rs` (delete).
- [x] [crates/cli/README.md](../../../crates/cli/README.md) (modify): the "Files" list gives the module layout, one entry for each file of `src/` and `src/commands/` with what it owns, in place of the `main.rs` and `fix.rs` entries.
- [x] [docs/agents.md](../../../docs/agents.md) (modify, line 19): "Its code is crates/cli/src/main.rs, and the M2 commands are in crates/cli/src/fix.rs" names files that no longer hold the commands. It names the crate's README for the layout instead, with `crates/cli/src/commands/` for the commands.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) "7. `crates/cli/` (M0 to M2)" (modify, rule 18): the `main.rs` bullet becomes the bullet of the command line's source, `crates/cli/src/`, with `main.rs` holding the parser and dispatch and the commands in `src/commands/`, and "The M2 commands are in `crates/cli/src/fix.rs`" names `src/commands/fix.rs` and `src/commands/control.rs`. No other text of the design changes, since no behavior changes.
- [x] Writing audit (rule 18) of crates/cli/README.md and docs/agents.md: the skills better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full on each changed document, with each skill's fixes in before the next runs. Findings, or "no finding", for each document and each skill under "## Writing audit".
- [x] Checks: `cargo fmt --all --check`, `cargo clippy -p cli --all-targets --locked -- -D warnings`, `cargo test -p cli --locked`, `scripts/tests/test_packaging.sh`, `scripts/check_docs.py`, and `scripts/check.sh` before the diff review.

## Test plan

*   `cargo test -p cli --locked`: every unit test passes in its new module, and every case of `cli_tests.rs` passes with the file unchanged. The count of unit tests run is 35, the same as at the baseline (`cargo test -p cli --locked -- --list` before and after, compared by test name without the module path).
*   `git diff --stat 52712fa -- crates/cli/tests/` is empty, and `crates/cli/Cargo.toml` and `Cargo.lock` are unchanged.
*   No behavior change, checked by a move check: for each function, constant and type of `main.rs` and `fix.rs` at the baseline, its body in the new layout is the same text apart from `pub(crate)`, `use` lines and module paths. The builder checks it with `git diff --color-moved=zebra --color-moved-ws=ignore-all-space 52712fa` and records that no moved block shows a changed line beyond those.
*   `scripts/tests/test_packaging.sh` passes: `DEFAULT_SOCKET` is still in `main.rs` with the same line.
*   `wc -l` of each module, recorded in the "Size" decision.

## Pre-review exclusions

*   No refactor beyond the move: duplicated code (such as the retries in `evidence_export` and `status`, or the request builders of `scope check` and `check`) stays as it is. A cleanup is a behavior risk and is not in the task.
*   No new tests. The task moves the tests that exist.
*   The `retest` and `uninstall` commands and the about 30 commands of later slices are not in this task.

## Writing audit

*   crates/cli/README.md, better-writing: the bullet of `src/gateway.rs` had a sentence of 24 words (over the 22 of a concept). Split into three sentences. No other finding.
*   crates/cli/README.md, no-ai-slop (detect, then edit): no finding.
*   crates/cli/README.md, humanizer: no finding.
*   docs/agents.md (line 19), better-writing: no finding.
*   docs/agents.md (line 19), no-ai-slop (detect, then edit): no finding.
*   docs/agents.md (line 19), humanizer: no finding.

Spec review: required

## Handoff

*   Step done: code-review tail. code-review.md already ends with the line "Blocking issues: none".
*   The diff review covered the build commit 7b47ee3. Only the records folder changed after it.
*   Head: the code-review tail commit on task/test-2353, on top of 8a133c0.
*   Next step: the pull request is ready to merge.
*   Files to read: docs/tasks/test-2353/code-review.md, docs/tasks/test-2353/followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
