# Checklist: M0-B README, SECURITY and CONTRIBUTING

Macro task: 01a283af-793b-7e1c-901c-4817428da6b4
Task id: test-2314
Branch: task/test-2314
Review baseline: e30ef4944adc199b884a0846dbd003abb95207d5
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Overview", "Goals", "Non-Goals", "What the tool claims", and for the state of the project "Milestones" (its "Demand gate" item) and "Target Files to Create/Modify", "1. Repository root (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (its docs step), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 19 (Security fixes)

## Goal

Write the three root documents: `README.md`, `SECURITY.md` and `CONTRIBUTING.md`. The claims in `README.md` match the design. AGENTS.md rule 19 links `SECURITY.md`. `scripts/check_docs.py` passes.

## Checked on 2026-12-17

*   M0-A (TEST-2313) has merged to `main` as e30ef49, the review baseline. This task depends on nothing else.
*   The repository `filipeaaoliveira/seawall` is private. `gh api repos/filipeaaoliveira/seawall/private-vulnerability-reporting` returns 404, so GitHub private vulnerability reporting is not available on it yet.
*   The `LICENSE` file is the Apache License 2.0. Its section 5 makes every contribution submitted for inclusion licensed under the same terms, unless the contributor states otherwise.

## Change targets

- [x] `README.md` (create). Sections, in this order:
    *   A title and one paragraph from the design's "Overview": a self-hosted tool for an organisation with no security team and one Linux administrator. It checks servers from the inside, applies a reversible fix after a person approves it, reverses it when a health check fails, re-tests on a timer and writes every action to a record that can be verified without the tool. The first slice has no AI.
    *   "What the tool claims": the five goals G1 to G5, each with its claim and its limit, in the words of the design's "Goals" table. The design size: one operator, up to 20 targets. The sentence of "What the tool claims": a closed finding means a check that failed on this target now passes, at this time, with these recorded inputs, and it does not mean the target is secure.
    *   "What the tool does not claim": each item of the design's "Non-Goals", and that the first slice does not address the gap "nobody is on watch when an attacker arrives".
    *   "State of the project": the tool does nothing yet. The work is at milestone M0, Foundations. No organisation has been asked whether it wants the tool, and the demand gate before M1 decides whether work goes on. There are no install steps until a milestone ships something to install.
    *   Links: the design `docs/designs/seawall.md`, the roadmap `docs/designs/roadmap.md`, `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md` and `AGENTS.md`.
- [x] `SECURITY.md` (create): how to report a flaw in this repository's own code. Report it privately through GitHub private vulnerability reporting (the "Report a vulnerability" button on the repository's Security tab), never in a public issue, pull request or task record. What a report holds: the affected file or component, the steps to reproduce, and the effect. What happens next: the owner decides on the fix, and the fix is not developed in public until it is released. A published flaw in a third-party dependency is public already: report it as a normal issue, and the update runs as a normal task. Which versions get fixes: none is released yet, so fixes go to `main`. The "Report a vulnerability" button is not available yet: it arrives when the repository becomes public. Until then, the reporter opens a public issue that asks for a private contact and holds no detail of the flaw. [⏳ ACK] the reporting channel (see below).
- [x] `CONTRIBUTING.md` (create): the contribution terms. A contribution is licensed under the Apache License 2.0, as section 5 of `LICENSE` says, with no separate contributor agreement. A contributor submits only work they have the right to license. Every change follows the process in `AGENTS.md`: it starts from a task, goes through the reviews, and merges only with `scripts/merge.sh`. An outside contributor starts by opening an issue that describes the change. The owner then creates the task and merges the result. Commits use Conventional Commits. A security flaw goes to `SECURITY.md`, not to a pull request.
- [x] [AGENTS.md](../../../AGENTS.md) rule 19 (modify): "as `SECURITY.md` says, once that file exists" becomes "as SECURITY.md says", with SECURITY.md as a Markdown link to the root file `SECURITY.md`. No other change to the rule.
- [x] Run `scripts/check_docs.py` on the four files. It passes.

## Test plan

*   `scripts/check_docs.py README.md SECURITY.md CONTRIBUTING.md AGENTS.md docs/tasks/test-2314/egm_lite_checklist.md` exits 0. It checks the links and the wording rules.
*   By reading: every claim and limit in `README.md` has its source in the design sections above, and `README.md` claims nothing that the design does not.
*   `grep -n 'SECURITY.md' AGENTS.md` shows rule 19 with a Markdown link whose target is `SECURITY.md`, and without "once that file exists".
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips, before each diff-review round.

## Edge cases

*   A reporter who sees no "Report a vulnerability" button: `SECURITY.md` says to open a public issue that asks for a private contact and holds no detail of the flaw.
*   A link in the new files that points to a file that does not exist fails `scripts/check_docs.py`, so every link targets a file at the baseline or in this change.

## Deferred empirical tests

*   [⏳ ACK] GitHub private vulnerability reporting is not available while the repository is private (checked above). The owner enables it when the repository becomes public. The test then: `gh api repos/filipeaaoliveira/seawall/private-vulnerability-reporting` returns `{"enabled":true}`. Until then, an agent in this repository reports a flaw as `SECURITY.md` says. This task cannot change the repository setting, which is the owner's decision.

## Pre-review exclusions

*   The design's "Target Files" lists "Install steps" for `README.md`. Nothing installs yet, and the Macro task asks for the state of the project instead. `README.md` says that install steps come with the first milestone that ships something to install.
*   `.github/workflows/ci.yml` from design section "1. Repository root (M0)" is not in this Macro task's file list. Another task adds it.
*   No code, no dependency and no check script changes. `scripts/check.sh` already runs `scripts/check_docs.py` on every Markdown file.

Spec review: required

## Handoff

*   Step done: triage of diff review round 1, Final verdict: LGTM, two P3 findings in followups.md.
*   Reviewed head: ad6a5cc99944a068ca03412a325bf6b4f8284772. Head: the commit "docs: triage of TEST-2314 diff review round 1".
*   Next step: pull request and code review.
*   Files to read: this checklist, diff-review.md, followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
