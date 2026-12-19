# Checklist: the milestone's evidence (CL0 task 11)

Macro task: 01a28b86-daba-72fa-8972-ba03726e7788
Task id: test-2365
Branch: task/test-2365
Review baseline: 27e598a5c92854121af7f6e8845409c1f1172fd2
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (MS1, AN1, HS1, DOC1), "Order and dependencies", "Shared interfaces and where they are first defined" (`protocol::MILESTONE`, `docs/check-library-answers.md`), "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": "macOS and A6" and "The aarch64 test", "Tasks." task 11), "Assumptions" (A6, A7, A14), "The Rust helper" ("Reproducible builds"), "Testing" ("On the range": the `refused-forced` row)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 10 `helper-build`) and "The integration check" (the `aarch64` and `range-test` steps, a Markdown-only change is light), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: tasks 9 and 10 are on `main`), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit)

## Goal

Record the evidence that CL0's pass condition holds, as CL0 task 11 of the design gives it. `docs/check-library-answers.md` gets the final answers of A6, A7 and A14 with the real helper, the two-folder build of `helper-build --check`, and the range runs: `range/test-m1.sh`, `range/test-m2.sh` and `seawall-range-test --case refused-forced` on both distributions. `protocol::MILESTONE` stays 0, because CL0 adds no design row (MS1). No behavior changes.

## Dependency

Task 9 (M3-I, TEST-2363) merged as 7835d0e, and task 10 (M3-J, TEST-2364) merged as 27e598a, the review baseline. The branch starts at 27e598a with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **MILESTONE.** `pub const MILESTONE: u8 = 0;` keeps its value. Its doc comment in `crates/protocol/src/lib.rs` says "0 for the first slice". It gets one clause: CL0 met its pass condition and keeps 0, because it adds no design row. The comment is the only change to the file, so no test changes.
*   **HS1.** `crates/protocol` changes, so the builder runs `cargo run --locked -p xtask -- helper-build`. A comment does not change the code, and the fixed `-C metadata` hash of xtask covers no source text, so `helper/SHA256SUMS` is expected to stay the same. `helper-build --check` in `scripts/check.sh` proves it. If the bytes change, the file changes with them and the answers document gives the new sums.
*   **The answers document.** A new section "CL0 pass condition" after A7, dated 2026-12-19 (UTC), with one row or paragraph per item of "Pass when", each with the run or command behind it:
    *   The 7 facts, 3 step types, modes, arguments and exit codes: `cargo test -p helper --locked` and the `helper-build` step of the `ci` run on `main` at the head the task records.
    *   `refused_input.rs` and `binary.rs` pass every case of the old `helper/tests/refused_input.sh`: the case count of `helper/tests/refused_input.sh --list` against the cases of `refused_input.rs`, and the test run.
    *   Two folders: `cargo run --locked -p xtask -- helper-build --check` from an empty `target` folder in the task's worktree and in a copy at another path on the build machine, both exit 0 with the sums of `helper/SHA256SUMS`, and the Linux run of the `ci` job on `ubuntu-26.04`.
    *   The aarch64 tests under `qemu-aarch64` in the `integration` job: the `aarch64` step's lines of an `integration` run on `main` after 7835d0e.
    *   On the range: `range/test-m1.sh` with only O1's change (`git log` of the file: cfe74a9 is its only change after M1), `range/test-m2.sh` unchanged since 572dee0 (`git log`), and `ok refused-forced` with `range-test: PASS` for the Debian 13 and Ubuntu 24.04 machines, from the `integration` run on `main` at 27e598a (run 50464237765) and `check-integration.sh: PASS range`.
*   **A6, A7 and A14.** A6: the section "The helper's bytes on each host" already holds the cross-host build. The task adds the two-folder run with the real helper and states that A6 holds for the helper as for the trial. A7: the closing sentence "The test of the real helper under `qemu-aarch64` in the `integration` job is CL0 task 11." is replaced by the lines of the `aarch64` step of a real `integration` run. A14: one sentence that M2's range test passed unchanged in the same run. Earlier text stays as it is, except the sentences that point forward to task 11.
*   **The range runs on the build machine's range.** When <range host> can run the range, the builder also runs `range/up.sh`, `range/test-m1.sh`, `range/test-m2.sh` and `seawall-range-test --run <range dir>/run --case refused-forced` there, with the values of the range settings file read at run time, and `range/down.sh` at the end. The document names it "the owner's range" and gives no host, user or folder. When the host cannot run it, the `integration` run alone is the evidence, and the document says so.
*   **Range time.** RT1 does not apply to CL0. The document gives the `integration` job's time of the recorded run as a fact only.
*   **DOC1.** No behavior changes. `docs/check-library-answers.md` is the only user-facing document that changes. `llms.txt` already lists it.

## Change targets

- [x] [crates/protocol/src/lib.rs](../../../crates/protocol/src/lib.rs) (Modify, line 22 to 25): the doc comment of `MILESTONE` names CL0, the value stays 0.
- [x] [helper/SHA256SUMS](../../../helper/SHA256SUMS) (Modify only if `helper-build` changes it, HS1). Not changed: `helper-build --check` gave the same sums.
- [x] [docs/check-library-answers.md](../../check-library-answers.md) (Modify): the section "CL0 pass condition", the A6 two-folder run, the A7 `integration` lines, the A14 sentence, as the decisions say. Full shas and run ids, no local absolute path, no range host detail.
- [x] Wait for `integration` run 50464237765 on `main` at 27e598a with `gh run watch 50464237765 --exit-status`, then read its log for the `aarch64` step, `ok refused-forced`, `range-test: PASS` and `check-integration.sh: PASS range`.
- [x] Two-folder build on the build machine: `helper-build --check` in the worktree and in a copy at another path in the scratchpad, each from an empty `target` folder.
- [x] The range on <range host>, when it can run it, as the decisions say. Ran: all four steps passed, then `range/down.sh`, and the folder was deleted.
- [x] Writing audit (rule 18) of `docs/check-library-answers.md`: better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes in before the next runs, recorded under "## Writing audit".
- [x] Targeted checks: `cargo fmt --all --check`, `cargo clippy -p protocol --all-targets --locked -- -D warnings`, `cargo test -p protocol --locked`, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   `integration` run 50464237765 at 27e598a ends with `check-integration.sh: PASS range`. If it fails, the builder reads the failed step and escalates when the cause is in CL0's code.
*   The two-folder build gives the sums of `helper/SHA256SUMS` in both folders.
*   The range on <range host>, as the decisions say.

## Unverified blind-spot risks

*   None. Every claim in the document comes from a run that the document names.

## Pre-review exclusions

*   Task 12 (release workflow), merged as 6ef2e63, and its first release, which HS2 governs.
*   RT1 and the range matrix, which start with CL2.
*   No change to the design document: "Pass when" and task 11 stay as they are.

## Writing audit

`docs/check-library-answers.md` (the A6, A7 and A14 edits and the section "CL0 pass condition"):

*   better-writing (concept page, 22-word limit, at most four sentences per paragraph): three sentences over 22 words split (the case comparison, the two-folder build machine, the range tree), the A6 paragraph and four paragraphs of the new section split to at most four sentences. Code blocks, identifiers and log lines unchanged.
*   no-ai-slop (detect, then edit): one awkward clause, "So did `range/up.sh` ... see below", rewritten as a plain sentence that names the section. No banned word, colon reveal, binary contrast or closing summary. The short "The aarch64 tests" section stays, as it maps one item of "Pass when".
*   humanizer: "the design's milestone table" named a table the design does not have, so it now says a row of a fact, step type or health type (MS1). The `integration` log block says "among others", since it is an excerpt. "with the build" became a sentence of its own.

Spec review: not required

## Handoff

*   Step done: build. Change targets done, scripts/check.sh run once after the commit.
*   Head: the commit "docs: CL0 pass condition evidence" on task/test-2365.
*   Next: diff review round 1, diff against the merge base with origin/main.
*   Read: this checklist, docs/check-library-answers.md "CL0 pass condition", crates/protocol/src/lib.rs.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
