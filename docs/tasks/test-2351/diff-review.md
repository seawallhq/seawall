# Diff review: TEST-2351

## Round 1

Reviewed head: 0e2cab67e437b5158cc97fef58d2aa81fd0df82e

[✅ LGTM]

The README sentence now matches the `case` pattern of step 1 in scripts/check-integration.sh (`*.md | docs/* | .claude/*`), AGENTS.md "The integration check" step 1 and the design's "Test range" ("every change outside the light paths of AGENTS.md"). The two `Config` doc comments are correct: `targets` loads `self.config.scope` for both `scope_check` and `check`, and both call `with_ssh(&self.config.read_key, ...)`. "One or more record lines" holds for every path in crates/gateway/src/main.rs: a refusal writes one line, `no_target` writes one line, `check_targets` writes one line for each target, and `check_files` writes one line for each target stopped at the gate and one line for each check file on a target that passed. The writing audit in the checklist has an entry for README.md under each of better-writing, no-ai-slop and humanizer. Its one edit, the split into two sentences, changes no fact, path or link. `scripts/check_docs.py` reports 0 problems at the reviewed head.

[P3] crates/gateway/src/main.rs line 5: "every request writes one or more record lines" does not cover a failed record write. `write` returns `None`, the request answers `record_failed()`, and it may write no line at all. The old wording had the same gap, so this change adds nothing new. Optional fix: "every request writes one or more record lines through the `evidence` crate, or answers that the record failed".

### Triage

*   [P3] crates/gateway/src/main.rs line 5, a failed record write: PROPOSE FIX, deferred to `followups.md`. The claim holds: `record_failed()` answers when `write` returns `None` (crates/gateway/src/main.rs lines 411, 617, 669, 710, 760 and 796), so such a request can write no line. The old comment had the same gap, the round passed, and a change outside the records folder after the reviewed head would need a new round (rule 5).

Final verdict: LGTM
