# Checklist: M2 close, documentation drift

Macro task: 01a28b85-1e1a-736c-93d3-39a6ca1fab99
Task id: test-2354
Branch: task/test-2354
Review baseline: 572dee0b02255b64f5799dab60a32ae0f26428dc
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 4: A human-only finding", "Check files" (the class table: human-only is advice only), "Processes on the tool's machine" (the gateway service bullet, `scope_check`, `fix_plan`, `fix_approve`, the command line bullets of `fix plan`), "The helper" (`inspect`), "Milestones" (M2), "Verification Plan" (Build, Helper), and [check_library.md](../../designs/check_library.md) CL0 (the Rust helper port)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2 has merged, `main` at 572dee0), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), "Lessons from earlier repositories" (tests stay away from real servers, real system files and the user's SSH keys)

## Goal

Fix the 15 contradictions that the M2 milestone close found between [docs/designs/seawall.md](../../designs/seawall.md), the READMEs and the code on `main`. Item 1 changes the code: a `fix_plan` of a human-only finding answers `not_reversible` with the finding's detail, and `seawall fix plan` prints it as advice, as CUJ 4 promises. Items 2 to 15 correct the documents to the code.

## Dependency

None. M2 (TEST-2345 to TEST-2350, TEST-2353) is on `main`. The branch starts at 572dee0, the review baseline.

## Decisions (item 1)

*   **Where the refusal moves.** Today `not_reversible` is refused before any connection ([crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) `plan`, around line 1172), so the gateway knows no installed version. To give the detail, a `fix_plan` of a human-only file runs the gate and the one check file on the target, as for a reversible file. The refusals before any connection stay, in their order: `stopped`, `config_invalid`, `scope_file_invalid`, `not_in_scope`, `unknown_check`, then `argument_not_in_file` for a human-only file whose argument the file does not list (for `package_version`, a package that is not a key of `detect.below`, or a null argument). For a human-only file of another fact, the check of the argument uses `file.detect.arguments` when the fact takes arguments, and needs a null argument when it takes none, as `file.plan` does for reversible files. `not_reversible` is no longer a refusal before any connection.
*   **No reservation and no plan id for a human-only file.** A human-only finding never becomes a plan, so the gateway does not reserve the target, gives no `target_busy` and reads no plan id. The gate and the check run as a read-only `check` of one file does, with no lock held. The check line has action `fix_plan` and `corr` null, as a `not_a_finding` check line has today.
*   **The response.** When the result for the argument is `finding`, the gateway writes one `refusal` line, action `fix_plan`, reason `not_reversible`, with `detail` in its `outputs`, and answers `{"ok":false,"error":"not_reversible","detail":<text>,"lines":[...],"fingerprint":<fp of the refusal line>}`, `lines` in the form of `check`. Otherwise (a gate refusal, a failed gate, `clean` or `check_failed`) the answer is `not_a_finding` as for a reversible file. The check line with state `finding` and action `fix_plan` opens a human-only pair for `retest`, as a `check` line does ([docs/agents.md](../../agents.md) around line 687): that stays true and is correct.
*   **The detail text.** For a `package_version` file: `<package> <installed version> is installed, and <fixed version> fixes it on <distribution>`, with the fixed version from `detect.below` for the `os_release` of the line. For a human-only file of any other fact (none is built in today, and the check library adds some): `<fact> [<argument>] is <value>`. One function in the gateway builds it from the check file and the check line, with unit tests for both forms.
*   **The command line.** `seawall fix plan` on `not_reversible` prints the check lines of `lines`, then `advice: <detail>`, then `a person must fix this: seawall applies no fix for a human-only check`, then the fingerprint line, and `seawall: fix plan refused: not_reversible` on standard error, exit 1, as `not_a_finding` is printed today ([crates/cli/src/commands/fix.rs](../../../crates/cli/src/commands/fix.rs) `plan_outcome`, around line 85). A `not_reversible` response with no string `detail` (an older gateway) prints no `advice:` line. With `--json`, the output is the response with `target` added, as for every refusal.
*   **The record.** A human-only `fix_plan` now writes two lines where it wrote one (the check line and the refusal). [docs/evidence-schema.md](../../evidence-schema.md) changes only if it lists the lines of `fix_plan`, which the builder checks with grep.

## Change targets

- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): item 1, `plan` as in the decisions above, and the detail function (here or in [crates/gateway/src/check_flow.rs](../../../crates/gateway/src/check_flow.rs)). It reads the fixed version from `detect.below` of the `CheckFile` ([crates/checks/src/lib.rs](../../../crates/checks/src/lib.rs)), the distribution from `os_release` in the `outputs` of the check line, and the installed version from the `value` of the result for the argument.
- [x] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify): `fix_plan_refusals` loses its `not_reversible` case and keeps `server.connections() == 0`. New tests with the fake SSH server of the file: `package-below-fixed` with `libde265-0` below its fixed version gives `not_reversible` with the detail text, a check line with action `fix_plan` and state `finding`, a `refusal` line with the detail, no plan and a free target (a reversible `fix_plan` of the same target right after is not `target_busy`). The same request with a version at or above the fixed one gives `not_a_finding`. An argument the file does not list gives `argument_not_in_file` with no connection.
- [x] [crates/cli/src/commands/fix.rs](../../../crates/cli/src/commands/fix.rs) (modify): item 1, the `not_reversible` output as in the decisions above. The check of the response form accepts `lines` on a `not_reversible` response.
- [x] [crates/cli/tests/cli_tests.rs](../../../crates/cli/tests/cli_tests.rs) (modify): a fake gateway answers `not_reversible` with `lines` and `detail`: the output has the check line, the `advice:` line, the sentence and the fingerprint, standard error has the refusal, exit 1. A case with no `detail` prints no `advice:` line. A `--json` case.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify):
    *   Item 1: CUJ 4 stays as it is, and "Processes on the tool's machine" `fix_plan` (the refusal order, the human-only path and its response) and the command line bullet of `fix plan` (the `not_reversible` output) say what the decisions above say.
    *   Item 2: the gateway service bullet, per file. The scope file is read at `scope_check`, `check`, `retest`, `fix_plan`, `fix_approve` and `fix_reverse` (`scope_target`), and at start when the record leaves plans open (recovery). The read key is read at `scope_check`, `check`, `retest`, `fix_plan` and `fix_approve`, and at start when plans are open, but not at `fix_reverse`, which calls neither `read::load_key` nor `with_ssh`. The builder checks each read in the code (`scope::load`, `read::load_key` in [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) and [crates/gateway/src/recover.rs](../../../crates/gateway/src/recover.rs)) and writes only what the code does.
    *   Item 4: `fix_approve`: `plan_not_pending` before `plan_expired`, the order of `pending` in [crates/gateway/src/fix_flow.rs](../../../crates/gateway/src/fix_flow.rs) (around line 354).
    *   Item 5: `fix_approve`: no `executor_busy` check before the move. The move to running (`start_approve`, fix_flow.rs around line 422) checks again that the plan is pending and not expired, then `stopped`, then `executor_busy` (8 plans run now). The refusals before it are `stopped`, `unknown_plan`, `plan_not_pending`, `plan_expired`, `scope_file_invalid`, `not_in_scope` and `read_key_invalid`, as `approve` in main.rs runs them.
    *   Item 6: "The helper", `inspect`: one fact on one line, except `pending`, which prints one plan id per line, or `none`.
    *   Item 7: `scope_check`: `read::outcome` ([crates/gateway/src/read.rs](../../../crates/gateway/src/read.rs), around line 151) gives `helper_failed` for any other exit, no exit status, output over 64 KiB, output that is not UTF-8, no value, and more than one line (except for `pending`). The gate reads `helper_checksum` through it. Only a one-line UTF-8 value reaches the comparison (gateway main.rs around line 568), and any such value that is not the shipped checksum, one that is not a checksum at all included, is `helper_checksum_mismatch`. The executor's gate uses the same `read::gate_checksum` and compares the same way (crates/executor/src/main.rs around line 442), so the design says the same of it where it describes it. The `helper_failed` text names these forms instead of "of the wrong form", and keeps them. In the `check_failed` reasons of `check` (around line 262), `helper_failed` names the same forms, and a one-line value that the fact does not allow stays `unexpected_value` from "Check files".
    *   Item 8: "Milestones" (M2): the range test sends each refused-input case that SSH can carry, and the cases it cannot carry (no words, an empty word, a blank inside a word) run only in `scripts/check.sh` step 10.
    *   Item 9: "Verification Plan" (Helper): `helper/tests/refused_input.sh` runs on the build machine in `scripts/check.sh`, and `range/test-m2.sh` sends its cases to both distributions over SSH. The Rust helper port (CL0 in [check_library.md](../../designs/check_library.md)) replaces this test.
    *   Item 1, "Verification Plan": the `crates/gateway/tests/gateway_tests.rs` bullet (around line 548) adds the human-only `fix_plan` cases (`not_reversible` with the detail, `not_a_finding` at or above the fixed version, `argument_not_in_file` with no connection), and the `crates/cli/tests/cli_tests.rs` bullet (around line 577) adds the `fix plan` `not_reversible` cases (with and without `detail`, `--json`).
    *   Item 10: "Verification Plan" (Build): no `cargo build` step. `cargo clippy --workspace --all-targets --locked` and `cargo test --workspace --locked` in `scripts/check.sh` build the code.
- [x] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify): item 3, the "Run" rows of `--scope` and `--read-key` with the per-file reads of item 2: `fix_reverse` is in the `--scope` row only. Item 1: the tests line adds the human-only `fix_plan` cases (`not_reversible` with the detail, `not_a_finding` at or above the fixed version, `argument_not_in_file` with no connection), and the README's description of `fix_plan`, if it has one.
- [x] [docs/agents.md](../../agents.md) (modify): item 1, "The fix_plan operation" (the refusals before any connection, the `not_reversible` row of its table, the human-only path and its response) and the refusal table of `seawall fix plan` (around line 280) with the new output. Item 7: the `scope_check` state table (around line 513): the `helper_failed` row names the forms instead of "of the wrong form" (any other exit, no exit status, output over 64 KiB, output that is not UTF-8, no value, or more than one line), and the `helper_checksum_mismatch` row says that it covers any one-line value that is not the shipped checksum, one that is not a checksum included. Items 4 and 5: the refusal table of "The fix_approve operation" (around line 603) lists `plan_not_pending` before `plan_expired`, and says that `executor_busy`, like the second `stopped`, is checked when the plan moves to running.
- [x] [crates/cli/README.md](../../../crates/cli/README.md) (modify): item 1, the `not_reversible` case in the list of the M2 test cases, and the output of `fix plan` if the README gives it.
- [x] [helper/install.md](../../../helper/install.md) (modify): item 6, "The facts" (around lines 106 and 115): one fact on one line, except `pending`.
- [x] [README.md](../../../README.md) (modify): item 11, "State of the project": M2, Fix and verify, is complete, and the next slice is the check library ([docs/designs/check_library.md](../../designs/check_library.md)). Item 12: the name "Fix and verify". Item 13: `seawall stop` makes the gateway refuse new plans while it keeps running, and `seawall resume` lifts that.
- [x] [llms.txt](../../../llms.txt) (modify): item 11, line 5: M2 is complete, and the next slice is the check library.
- [x] [crates/executor/README.md](../../../crates/executor/README.md) (modify): item 14, line 5: the gateway calls the executor from `fix_approve` and `fix_reverse`.
- [x] [docs/threat-model.md](../../threat-model.md) (modify): item 14's sibling (around line 42): the gateway calls the executor from `fix_approve` and `fix_reverse`, and the executor's unit no longer waits for the fix flow, which shipped in M2.
- [x] [range/README.md](../../../range/README.md) (modify): item 15: a range run writes the private keys `read_key` and `write_key` and the guest password into `<dir>/run/`, `down.sh` deletes the folder, and it is never committed. The range folder comes from `SEAWALL_RANGE_DIR` and is outside the repository. The builder checks [scripts/check-integration.sh](../../../scripts/check-integration.sh) and [.github/workflows/integration.yml](../../../.github/workflows/integration.yml) for where CI puts `<dir>`. If it can be inside the worktree, [.gitignore](../../../.gitignore) gets an entry for it, else the README says why no entry is needed.
- [x] Writing audit (rule 18) of each changed user-facing document: README.md, crates/gateway/README.md, crates/cli/README.md, crates/executor/README.md, docs/agents.md, docs/threat-model.md, helper/install.md, range/README.md (and docs/evidence-schema.md if it changes): better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full, with the fixes of each skill in before the next runs. Findings, or "no finding", for each document and skill under "## Writing audit". llms.txt is not Markdown and has no audit.
- [x] Checks while iterating: `cargo test -p` and `cargo clippy` of the gateway and the CLI crates, `scripts/check_docs.py`. Then `scripts/check.sh` before the diff review.

## Test plan

*   Gateway integration tests (crates/gateway/tests/gateway_tests.rs) for the human-only `fix_plan`: finding gives `not_reversible` with the detail and the lines, at or above the fixed version gives `not_a_finding`, an unlisted argument gives `argument_not_in_file` with no connection, and the target stays free.
*   Unit tests of the detail function for a `package_version` file and for another fact.
*   A unit test of the argument rule of a human-only file of another fact (arguments from `file.detect.arguments`, or null when the fact takes none), when a test can build such a check file.
*   CLI tests (crates/cli/tests/cli_tests.rs) for the `not_reversible` output with and without `detail`, and with `--json`.
*   `scripts/check.sh` passes clean. The `integration` job runs the range tests on the pull request, because the change touches crates. `range/test-m2.sh` does not call `fix plan` on `package-below-fixed`, so it needs no change.

## Pre-review exclusions

*   CUJ 4's text does not change: the code now does what it says.
*   No new refusal reason and no new operation. `not_reversible` keeps its name and gains `detail` and `lines`.
*   The drift report of 2026-12-19 is kept outside the repository. The Macro task lists its 15 items, and this checklist is the record of them.
*   No change to the helper, the executor code or `range/test-m2.sh`.
*   No new dependency.

## Known risks

*   Spec review round 2, finding 1 [P1] (item 7, `helper_failed` and `helper_checksum_mismatch`): the triage rewrote the item 7 bullets of the seawall.md and docs/agents.md change targets to the forms of `read::outcome`. No spec round reviewed the rewrite. The diff reviewer checks the item 7 text against crates/gateway/src/read.rs `outcome` and the gates of the gateway and the executor.

## Known blind spots

*   None open. The line numbers of the Macro task are from the drift report: the builder finds each place by grep and corrects the text to the code it reads, not to the report.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

## Writing audit

The audit covers the text that this task added or changed in each document.

*   README.md: better-writing: no finding. no-ai-slop: detect found a flourish, "is complete, and with it the milestones of the first slice"; edit made it "is complete. It is the last milestone of the first slice." humanizer: no finding.
*   crates/gateway/README.md: better-writing: two sentences over 22 words (the `not_reversible` sentence of the intro, the human-only `fix_plan` test sentence), each split in two. no-ai-slop: no finding. humanizer: no finding.
*   crates/cli/README.md: better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   crates/executor/README.md: better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   docs/agents.md: better-writing: two sentences over 22 words (the `helper_checksum_mismatch` row, the `not_reversible` refusal sentence of "The fix_plan operation"), each split. no-ai-slop: no finding. humanizer: no finding.
*   docs/threat-model.md: better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   helper/install.md: better-writing: no finding. no-ai-slop: no finding. humanizer: no finding.
*   range/README.md: better-writing: two sentences over 22 words (the list of secrets in `<dir>/run/`, the sentence on where the range folder is), split into four. no-ai-slop: no finding. humanizer: no finding.
*   range/README.md, after code-review finding 2: better-writing: the paragraph on secrets had more than four sentences, so it became a list of the files that hold secrets and two short paragraphs. no-ai-slop: no finding. humanizer: no finding.
*   docs/evidence-schema.md lists no lines of `fix_plan`, so it did not change and has no entry.

Spec review: required

## Code-review fixes

*   Finding 1 (AGENTS.md line 3): removed ", after M2 closes", so that it matches README.md and llms.txt.
*   Finding 2 (range/README.md, secrets in `<dir>/run/`): the paragraph now names `guest_password`, `<name>.provision.env`, `<name>.user-data` and `<name>.seed.img` as files that hold secrets (range/up.sh lines 250, 278 to 293, 305 to 310, 326). The P3 item in followups.md is closed and removed.

## Handoff

*   Step done: code-review fixes of findings 1 and 2, committed; scripts/check.sh run after the commit.
*   Head: the commit `fix: code-review findings of TEST-2354`; last reviewed head 965f314a2705a9426a975e84831bbfd241c20336.
*   Next step: fix-diff review round (rule 16) of `git diff 965f314a2705a9426a975e84831bbfd241c20336`, in diff-round-2.diff of the runner's round folder.
*   Files to read: code-review.md, the "## Code-review fixes" section of this checklist.
