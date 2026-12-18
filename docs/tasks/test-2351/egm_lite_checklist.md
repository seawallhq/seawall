# Checklist: M1 close: documentation drift

Macro task: 01a28a5f-fc2b-7787-82fb-aff77ebd62e7
Task id: test-2351
Branch: task/test-2351
Review baseline: e1616e6d5eb59314c4d40113ce92d1410be2f7cf
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Test range" and "Processes on the tool's machine"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" and its section "The integration check" (the light paths), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, writing audit)

## Goal

Fix the contradiction that the M1 drift check found on `main`, and the two stale comments it noted. README.md says that `range/test-m1.sh` runs in CI on each change that touches more than the documentation. [scripts/check-integration.sh](../../../scripts/check-integration.sh) skips the range for a change whose files are all on the light paths: any `*.md` file, `docs/` and `.claude/`. AGENTS.md, "The integration check", and the design's "Test range" say the same. `.claude/` is not documentation, so the README sentence is wrong. In [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs), two comments no longer match the code. No behavior changes.

## Dependency

None open. The branch starts at e1616e6 (TEST-2341, the M1 range test and the `integration` workflow), the review baseline.

## Change targets

- [x] [README.md](../../../README.md) line 47 (modify, rule 18), "State of the project": the sentence "It runs in CI on each change that touches more than the documentation." says instead that the range test runs in CI on each change that touches a file outside the light paths of [AGENTS.md](../../../AGENTS.md), "The integration check", and names them: any `*.md` file, `docs/` and `.claude/`. The rest of the bullet stays.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) lines 86-89 (modify, comments only): the doc comments of `Config::scope` and `Config::read_key` say "read at each `scope_check` request". `check` reads both too: `targets` loads `self.config.scope` (line 631), and `scope_check` (line 684) and `check` (line 733) both call `with_ssh(&self.config.read_key, ...)`. The comments name both requests, `scope_check` and `check`.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) line 5 (modify, comment only): the module comment says "every request writes one record line". Line 11 of the same comment says that `check` writes one record line for each check file and target. The comment says instead that every request writes one or more record lines through the `evidence` crate. Exec checks in the code that every request path writes at least one line before it keeps "one or more", and otherwise names the paths as they are.
- [x] Section "Writing audit" of this checklist (fill during exec): README.md is a user-facing document, so the changed text gets the better-writing, no-ai-slop (detect mode first, then edit) and humanizer skills in full, in that order, with the findings and changes per skill. The audit changes wording only.
- [x] Run `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings`, `cargo test -p gateway --locked` and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

No behavior changes, so no new test. The comment edits must leave the gateway build, clippy and tests as they are. `scripts/check_docs.py` checks the README link and wording. A reviewer compares the README sentence with the `case` pattern of step 1 in scripts/check-integration.sh (`*.md | docs/* | .claude/*`) and with AGENTS.md, "The integration check".

## Writing audit

README.md, "State of the project", the changed sentence of the M1 range test bullet:

*   better-writing (class: concept, limit 22 words): one finding. The first draft, "It runs in CI on each change that touches a file outside the light paths of AGENTS.md, "The integration check": any `*.md` file, `docs/` and `.claude/`.", had 26 words. Changed: split into two sentences, "It runs in CI on each change that touches a file outside the light paths." and "AGENTS.md, "The integration check", names the light paths: any `*.md` file, `docs/` and `.claude/`." The bullet now has four sentences, the paragraph limit.
*   no-ai-slop: detect mode, no finding. The colon introduces a list, not a reveal. No edit.
*   humanizer: no finding. The repeated "light paths" is the defined term, kept on purpose. No edit.

## Pre-review exclusions

*   The light paths themselves do not change. scripts/check-integration.sh is a gate file (AGENTS.md rule 8), and the task fixes the README only.
*   The design's "Test range" already says "every change outside the light paths of AGENTS.md", so it needs no change.
*   The drift report lives in the coordinator's checkout, not in git. This checklist names its three items from the Macro task.

## Contested findings

None yet.

Spec review: not required

## Handoff

*   Step done: build. README.md line 47 and the three comments of crates/gateway/src/main.rs changed, writing audit recorded, targeted checks passed.
*   Head: the build commit on top of 0bad5a8. scripts/check.sh runs on it.
*   Next step: diff review round 1.
*   Files to read: docs/tasks/test-2351/egm_lite_checklist.md, README.md line 47, crates/gateway/src/main.rs lines 1-15 and 84-90.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
