# Checklist: crates/checks, gateway and executor use crates/protocol (CL0 task 4)

Macro task: 01a28b86-d16b-7f5a-9145-38f3b971f3ee
Task id: test-2358
Branch: task/test-2358
Review baseline: 4360159b9f17097e985c9d961490e2fc5f36f5fb
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, MS1, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined" (the row of `protocol::MILESTONE` and `args.rs`), "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": `args.rs` and `tables.rs`, "Tasks." task 4, and tasks 5 and 8 for what this task leaves to them), "The Rust helper" ("Crates": one copy of every fact, form, table, step type and of Debian version order), "Step types" (the From column and "Staging"), "Health types" (the From table), "Facts" (the From column of "Sources, parsers and milestones"), [seawall.md](../../designs/seawall.md) "Closed lists", "Check files" and the helper's parameter rules above "Closed lists"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (cargo fmt, clippy, test and deny on the changed crates, and the change is heavy for the integration check), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-B, TEST-2356, is on `main` at 4360159), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency)

## Goal

`crates/checks`, the gateway and the executor take the first slice's closed lists, argument forms, tables, guard delay range and Debian version order from `crates/protocol`, and their own copies are deleted, as CL0 task 4 gives it. The cross-copy tests `one_list_matches_the_helper` and `one_list_matches_the_gateway` go, because one copy is left. `one_list_matches_the_design` follows MS1. The task is atomic: the moved code and the deleted tests change in one merge.

## Dependency

M3-B (TEST-2356, CL0 task 2) is on `main` at 4360159, the review baseline: `crates/protocol` exists with `facts.rs`, `steps.rs`, `tables.rs`, `args.rs`, `debver.rs` and `MILESTONE = 0`. The branch starts at 4360159. No code of an unmerged task is needed.

## Decisions

*   **One copy of each type.** `crates/checks` re-exports `protocol::facts::{Fact, FACTS}`, `protocol::steps::{StepType, STEP_TYPES, HEALTH_TYPES}`, `protocol::steps::HealthType` as `Health` and `protocol::tables::ACCOUNTS`, so `checks::Fact`, `checks::StepType`, `checks::Health` and the list paths stay valid for the gateway and the tests. Its own enums `Fact`, `StepType` and `Health` with their `ALL`, `as_str` and `from_name` are deleted ("The Rust helper", "Crates": one copy of every fact and step type). The check-format rules that only `crates/checks` has stay in `crates/checks` as private free functions: `valid_finding(fact, value)`, `repairs(step)` and `fact_of(step)`. A caller of `as_str()` uses `name()`, and a caller of `takes_argument()` uses `!fact.arguments().is_empty()`. `reachability_affecting()` has the same name in `crates/protocol`.
*   **Forms from `crates/protocol`.** `crates/checks/src/lib.rs` deletes `NEVER_LOCKED`, `LISTENING_VALUES`, `valid_account_name`, `valid_port`, `valid_package_name`, `valid_distribution`, `valid_plan_id`, `decimal_in`, `split_prefix`, `valid_ipv4_entry`, `hextets`, `valid_ipv6_entry`, `valid_addresses` and the five Debian version functions, and calls `protocol::args`, `protocol::tables` and `protocol::debver`. `valid_id` and `MAX_ARGUMENTS` stay: they are check-file forms, not helper forms. The argument check of `detect.arguments` is `Fact::check_arguments(&[argument])`, and `can_print` is `protocol`'s `Fact::can_print`. Two behavior changes come with the move, as the exclusions of TEST-2356 planned: a plan id that starts with a digit is refused (the helper's form), and an epoch that is not all ASCII digits is refused (`+1:2.0-1`).
*   **Unit tests of `crates/checks/src/lib.rs`.** `enums_follow_the_lists`, `debian_versions_compare_as_dpkg_does`, `debian_version_forms`, `refused_ports`, `refused_address_lists`, `refused_account_names`, `package_names_and_plan_ids` and `distribution_forms` test the deleted functions, whose cases `crates/protocol/tests/` already holds, so they are deleted. Before the deletion, the builder checks that each case of them is in `crates/protocol/tests/args_tests.rs`, `debver_tests.rs` or the unit tests of `facts.rs` and `steps.rs`, and adds a missing case there. `ids` stays.
*   **Gateway, `read.rs`.** `FACTS` is `protocol::facts::FACTS` (re-exported as `gateway::read::FACTS` when a caller of the crate uses that path, else imported). `valid_account_name`, `valid_port` and `valid_package_name` are deleted. `command(fact, argument)` finds the fact with `Fact::from_name`, else `InvalidFact("unknown fact ...")` as today, and checks the words with `Fact::check_arguments`, with the `ArgError` message in the `InvalidFact` detail. The reason stays `invalid_fact` for every refusal. The 64 KiB limit `MAX_OUTPUT` of `read.rs` becomes `pub use protocol::facts::MAX_OUTPUT`, because the executor names `read::MAX_OUTPUT`. Its tests `each_fact_with_and_without_its_argument` and `argument_forms_at_their_edges` stay and pass unchanged.
*   **Gateway, callers of the checks types.** `check_flow.rs` and `fix_flow.rs` use `name()` for `as_str()` and `!arguments().is_empty()` for `takes_argument()`. `Plan::from_json` in `fix_flow.rs` finds the step with `StepType::from_name` in place of its own array of the three variants. `fix_flow.rs` deletes its `GUARD_DELAY` copy and checks `raw.guard_delay_seconds` against `protocol::GUARD_DELAY_SECONDS` after a non-negative conversion, with the same error text. These two files are not in the task's file list. They change only because the types and the guard delay range they use move, and the record lines that they write do not change.
*   **Executor.** `valid_plan_id`, `valid_account_name`, `valid_port`, `valid_addresses`, `type Form` and `STEPS` are deleted. `parse_request` uses `protocol::args::valid_plan_id`, `StepType::from_name` for the step and `StepType::check_words` for `params`, and `protocol::GUARD_DELAY_SECONDS` for the guard delay. `Request.step` holds the `StepType` (or its `name()`). Every refusal stays `malformed_request`. This makes the executor stricter, as the design wants: `account_lock` takes only an account of `ACCOUNTS` and not of `NEVER_LOCKED`, and the addresses of `firewall_restrict_port` need the full form of `valid_addresses` instead of the character filter `^[0-9a-f.:/,]{1,800}$`. The unit tests in `main.rs` that use `olduser` or a character-filter address change to a listed account and a valid address. In `word_forms_at_their_edges`, the account cases `a` followed by 31 `b` and `_svc-1` become refusals or are removed, because neither is in `ACCOUNTS` and `crates/protocol/tests/args_tests.rs` already holds the 32-character edges of `valid_account_name`, and the case `allowed(&"1".repeat(800))` becomes a refusal. New cases check that `olduser`, `root` and `10.0.0.1/8` (host bits) are refused.
*   **`crates/executor/tests/executor_tests.rs`.** Not in the task's file list. Its apply cases `p3` and `p4` send `account_lock olduser`, which the stricter form refuses, so they change to `guest`, an account of `ACCOUNTS`.
*   **`crates/gateway/tests/gateway_tests.rs`.** The `ACCOUNTS` copy is deleted and the test uses `protocol::tables::ACCOUNTS`. `protocol` is a normal dependency of `gateway`, so the integration test can name it.
*   **`Cargo.toml` of the three crates.** Each adds `protocol = { path = "../protocol" }` under `[dependencies]`. No external dependency is added or updated (rule 20). `Cargo.lock` gains the three dependency edges, by `cargo build`.
*   **`one_list_matches_the_design` (MS1).** It keeps the comparison of the four bullets of seawall.md "Closed lists" with `FACTS`, `STEP_TYPES`, `HEALTH_TYPES` and `ACCOUNTS`, now the lists of `crates/protocol`. It adds the rows of check_library.md: it reads the From cell of each row of the fact table under "Sources, parsers and milestones" ("Facts"), of the "Health types" From table and of the "Step types" table. The comparison is a function of the milestone, called with `protocol::MILESTONE` for the real check. The fact table has no "First slice" row: its From cells are CL1 to CL4, because the first slice's 7 facts are not rows there. So at `MILESTONE = 0` no fact row is compared, and the test asserts instead that the fact rows parse with their From value (`approver_keys` is 1, `scan` is 4) and that the comparison at milestone 1 fails because `approver_keys` is not in `FACTS`, which shows that the table is read. "First slice" is 0, "CLn" is n, and a cell that names two milestones counts its first. A fact or health type row with From at or below `protocol::MILESTONE` must have each of its back-quoted names in `FACTS` or `HEALTH_TYPES`. A step type row with From at or below `MILESTONE` must be in `IMPLEMENTED_STEPS`. With `MILESTONE = 0`, that is `ssh_reconnect`, `tcp_connect`, `account_lock`, `firewall_restrict_port` and `ssh_disable_password_login`. The test also asserts that it found at least one row in each table, and a rename case for seawall.md "Closed lists", the "Health types" table and the "Step types" table: the test fails when a First slice name is renamed in the design text it reads. A step type row with no From cell (the table's later rows have one) fails the test, so a row cannot drop out unseen.
*   **Deleted tests.** `one_list_matches_the_helper`, `one_list_matches_the_gateway` and their helpers `function_body`, `helper_facts`, `helper_steps`, `helper_accounts` and `gateway_facts`. The shell helper stays in use until task 8. Its lists stay checked by `helper/tests/refused_input.sh` and the range tests, and task 5 makes the Rust helper use `crates/protocol`.
*   **HS1.** The change touches `Cargo.lock`, but `helper/SHA256SUMS` does not exist until task 7, so no checksum file changes.
*   **AN1.** The task settles no assumption, so `docs/check-library-answers.md` does not change.
*   **DOC1 and rule 18.** `crates/checks/README.md`: the `src/lib.rs` bullet says that the closed lists live in `crates/protocol` and that `crates/checks` re-exports them. The `tests/format_tests.rs` bullet says that a test checks the lists against "Closed lists" of seawall.md and against the From rows of check_library.md under MS1. The sentence that `read.rs` keeps its own `FACTS` is replaced: the gateway takes `FACTS` from `crates/protocol`. `crates/protocol/README.md`: "No crate uses this one yet" becomes the users: `crates/checks`, the gateway and the executor, and from CL0 task 5 the Rust helper. The `//!` doc of `crates/checks/src/lib.rs` changes the same way. `crates/executor/README.md`: the [Cargo.toml] bullet of "Files" also names `protocol`, for the step and plan id forms and the guard delay range. `docs/designs/seawall.md`: the executor bullet of "Processes on the tool's machine" (the "Requests:" item) says today that the executor checks an account name `^[a-z_][a-z0-9_-]{0,31}$` and allowed addresses `^[0-9a-f.:/,]{1,800}$`, and that "The helper keeps the full rules". That sentence is rewritten: before it connects, the executor checks the words with the forms of `crates/protocol`, the ones the helper uses: the plan id `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, a guard delay a JSON integer from 30 to 3600, and for `params` the words of each step type, an account of the helper's account list that is not `root`, `seawall-read` or `seawall-write`, a port from 1 to 65535 and the full allowed-address form of "Check files". The "6. `crates/executor/`" part of seawall.md only points to that bullet, so it does not change. CL0 task 8 edits only "The helper" and "Closed lists" of seawall.md, so this task owns the sentence. The file is under `docs/designs/`, so it has no writing audit. The rest of check_library.md is not changed: task 4 does what it says.

## Change targets

- [x] `crates/checks/Cargo.toml` (modify): `protocol` path dependency.
- [x] `crates/checks/src/lib.rs` (modify): re-exports, deleted enums and functions, the three private free functions, the deleted unit tests, crate docs.
- [x] `crates/checks/tests/format_tests.rs` (modify): the two cross-copy tests and their helpers deleted, `one_list_matches_the_design` under MS1, `as_str` callers renamed.
- [x] `crates/checks/tests/library_tests.rs` (modify only if the rename needs it): `plan.step.as_str()` becomes `name()`.
- [x] `crates/gateway/Cargo.toml` (modify): `protocol` path dependency.
- [x] `crates/gateway/src/read.rs` (modify): `FACTS`, `MAX_OUTPUT`, `Fact::from_name` and `Fact::check_arguments` from `crates/protocol`, the per-fact checks deleted.
- [x] `crates/gateway/src/check_flow.rs`, `crates/gateway/src/fix_flow.rs` (modify): the renames, `StepType::from_name` and `protocol::GUARD_DELAY_SECONDS`.
- [x] `crates/gateway/tests/gateway_tests.rs` (modify): `protocol::tables::ACCOUNTS`.
- [x] `crates/executor/Cargo.toml` (modify): `protocol` path dependency.
- [x] `crates/executor/src/main.rs` (modify): the `valid_*` functions, `Form` and `STEPS` deleted, the step forms and the guard delay range from `crates/protocol`, unit tests as the decisions say.
- [x] `crates/executor/tests/executor_tests.rs` (modify): `olduser` becomes `guest`.
- [x] `Cargo.lock` (modify): by `cargo build`.
- [x] `crates/protocol/tests/` (modify only for a case of a deleted `crates/checks` unit test that is missing there).
- [x] `crates/checks/README.md`, `crates/protocol/README.md`, `crates/executor/README.md` (modify): as DOC1 above.
- [x] `docs/designs/seawall.md` (modify): the executor's checks in the "Requests:" item of the executor bullet, as DOC1 above.
- [x] Writing audit (rule 18) of `crates/checks/README.md`, `crates/protocol/README.md` and `crates/executor/README.md`: better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full, each skill's fixes in before the next. Findings per document and skill under "## Writing audit".
- [x] Checks while iterating: `cargo fmt --all --check`, `cargo clippy -p checks -p gateway -p executor -p protocol --all-targets --locked -- -D warnings`, `cargo test -p checks -p gateway -p executor -p protocol --locked`, `cargo deny check`, `scripts/check_docs.py`. Before the diff review: `scripts/check.sh`.

## Test plan

*   `cargo test -p checks -p gateway -p executor -p protocol --locked` passes. Every existing test of `format_tests.rs`, `library_tests.rs`, `gateway_tests.rs`, `executor_tests.rs` and the unit tests in `read.rs`, `check_flow.rs`, `fix_flow.rs` and the executor passes, apart from the deleted tests and the account and address changes above.
*   `one_list_matches_the_design` passes with `MILESTONE = 0`. Its rename cases fail the comparison for seawall.md, the "Health types" table and the "Step types" table. For the fact table, the rows parse with their From value (`approver_keys` 1, `scan` 4), and the comparison at milestone 1 fails on `approver_keys`.
*   New executor unit cases: `account_lock olduser`, `account_lock root` and `firewall_restrict_port 5432 10.0.0.1/8` give `malformed_request`. `account_lock guest` and `firewall_restrict_port 5432 10.0.0.0/8,fd00::/8` are accepted. A guard delay of 29 and 3601 is refused, 30 and 3600 accepted.
*   A `crates/checks` format test refuses a `pending` check file whose `detect.finding` is a plan id that starts with a digit.
*   `grep -rnE 'fn valid_(account_name|port|package_name|plan_id|addresses|distribution|debian_version)' crates/checks crates/gateway crates/executor` finds nothing, and `grep -rnE 'const (FACTS|STEP_TYPES|HEALTH_TYPES|ACCOUNTS|NEVER_LOCKED|LISTENING_VALUES)' crates` finds only `crates/protocol`. `rg` with the same patterns also does.
*   `scripts/check_docs.py` passes for the three README files and `docs/designs/seawall.md`.
*   The change is heavy for `scripts/check-integration.sh`, and the range runs it. The shipped gateway and executor change, so the M1 and M2 range tests must stay green: the plans of the range use listed accounts and valid address lists.

## Pre-review exclusions

*   The Rust helper and its use of `crates/protocol`: tasks 5 and 6. `helper/seawall-helper` and `helper/tests/refused_input.sh` stay as they are until task 8.
*   `HelperSums` in `scope.rs` and the gate: task 8. `helper/SHA256SUMS`: task 7.
*   The parsers of the 7 facts: task 3.
*   The command line (`crates/cli`): the task names no change there. It checks step and health types of a `fix_plan` response by its own table, which a later task can move.
*   The `none` plan id of `followups.md` of TEST-2356: a design change, not this task.
*   `gateway/src/main.rs` and `recover.rs`: they keep their own guard delay and plan id handling unless they call a deleted function. A deleted function they call is replaced by the `crates/protocol` one.

Spec review: required

## Writing audit

*   `crates/checks/README.md`. better-writing: the new tests bullet had a sentence of about 30 words, over the concept limit of 22, so it is now two sentences. no-ai-slop (detect, then edit): no pattern found, no change. humanizer: no pattern found, no change.
*   `crates/protocol/README.md`. better-writing: the new users sentence is within the limits, no change. no-ai-slop (detect, then edit): no pattern found, no change. humanizer: no pattern found, no change.
*   `crates/executor/README.md`. better-writing: the link label "protocol" changed to "the [protocol] crate", the same noun as "the [gateway] crate" in the bullet. no-ai-slop (detect, then edit): no pattern found, no change. humanizer: no pattern found, no change.

## Handoff

*   Step done: verify fix, the last line of diff-review.md changed to "Final verdict: LGTM". The round had only 2 P3 findings, both in followups.md, so it passes. A records-only change, so no new round (rule 5).
*   Head: the commit "docs: diff review verdict line (TEST-2358)" on task/test-2358, parent 17bcf393d085935f72127a957ab91ba0d8ae690b.
*   Next: run the verify step.
*   Read: this checklist, diff-review.md, code-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
