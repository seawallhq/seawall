# Spec review: test-2367

## Round 1

[✅ LGTM]

[P2] Decisions, "`scripts/check_docs.py` rule `verdict`": the rule says "the last line of the section" without saying where a `## Round ` section ends. If the code ends a section at any `## ` heading, a reviewer output that holds a heading such as `## Findings` hides the triage's verdict line, and the rule reports "no verdict" for a correct round. No current record has such a heading: a grep of `spec-review.md` and `diff-review.md` finds only `## Round ` headings at level 2. Fix: state that a section runs from its `## Round ` heading to the next `## Round ` heading outside a fenced block, or to the end of the file. Add one test case to `scripts/tests/test_check_docs.sh` where the reviewer output holds a `## ` heading.

[P2] Decisions, "Runner guard": the plan says the `verdict-fix` step commits and returns a head, but it does not say what that head does to the next round of a failing, non-last diff round. In that round, triage item 4 already ran `scripts/check.sh` and wrote the next round's diff file at the triage head. If `st.head` moves to the fix commit, the next round's `Reviewed head:` names a commit that the diff file and the check log do not match. The difference is one records line, but the plan leaves it implicit. Fix: say that `st.head` takes the fix step's head. Then either accept and record the records-only mismatch, or run the fix before the check and diff-file part of item 4. Stub flow (4) asserts the chosen behavior.

[P2] Targets, `scripts/tests/task-runner/stub.mjs`: "the stub triage answers return `final_verdict`" does not say how about 20 existing flows get the right line. Many failing-round flows use `ok(H.x)` for triage, and the existing `cleanScript` shares one answer per label. If the stub gives a fixed `Final verdict: LGTM`, every failing-round flow runs an unexpected `verdict-fix` step and its label assertions break. Fix: name a helper, for example `triaged(head)` as a function answer `(prompt) => ...`. It derives the expected line from the triage prompt: LGTM, `findings 1 P1`, or `known risks` when the prompt says so. Only the new flows override it with a wrong line.

[P2] Targets, `scripts/README.md`: the `check_docs.py` row says "links, the wording and the local paths". After this change that row is out of date, so the edit is not conditional. `scripts/README.md` is a user-facing document under AGENTS.md rule 18. Fix: make the target unconditional, and plan the writing audit with the three skills (better-writing, no-ai-slop detect then edit, humanizer), recorded under a `## Writing audit` heading in the checklist.

[P3] Decisions, "Triage prompt": the new item that runs `scripts/check_docs.py` on the records file only catches a wrong verdict when the builder follows it. The runner guard catches it from a self-reported `final_verdict`. Neither reads the file. The deterministic catch before the verify step is the `scripts/check.sh` run of the publish step. Fix: one sentence in the Goal or Decisions that names the publish step's `scripts/check.sh` run as the deterministic backstop, so the claim "before the verify step" is exact.

### Triage

1.  [P2] Section end for the rule `verdict`: PROPOSE FIX. The checklist rule did not say where a `## Round ` section ends. Trivial spec fix, applied to the checklist: a section runs from its `## Round ` heading to the next `## Round ` heading outside a fenced block, or to the end of the file, and `scripts/tests/test_check_docs.sh` gets a case whose reviewer output holds a `## ` heading.
2.  [P2] Head after a `verdict-fix` step: PROPOSE FIX. Trivial spec fix, applied to the checklist: `st.head` takes the fix step's head, and the fix step runs before the `scripts/check.sh` run and the next round's diff file of triage item 4, so the next round's `Reviewed head:`, its diff file and its check log name the same commit. Stub flow (4) asserts it.
3.  [P2] Stub triage answers: PROPOSE FIX. Confirmed: `cleanScript` in `scripts/tests/task-runner/stub.mjs` gives triage steps `ok(H.x)`, one answer per label. Trivial spec fix, applied to the checklist: a helper `triaged(head)` returns a function answer that derives the expected line from the triage prompt (LGTM, `findings 1 P1`, or `known risks` when the prompt asks for it); only the new flows override it with a wrong line.
4.  [P2] `scripts/README.md`: PROPOSE FIX. Confirmed: its `check_docs.py` row says "Checks the links, the wording and the local paths of the Markdown files", which the new rule makes out of date. Trivial spec fix, applied to the checklist: the target is unconditional, and the writing audit of rule 18 (better-writing, no-ai-slop, humanizer) is recorded under `## Writing audit` in the checklist.
5.  [P3] Deterministic backstop: PROPOSE FIX. Trivial spec fix, applied to the checklist: the Goal names the `scripts/check.sh` run of the publish step as the deterministic catch before the verify step.

No finding goes to `followups.md`: each fix was trivial and applied to the checklist.

Final verdict: LGTM
