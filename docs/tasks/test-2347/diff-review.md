# Diff review: TEST-2347

## Round 1

Reviewed head: e61e66cb0937fffa81d94440cde9495e32358ebe

[✅ LGTM]

Reviewed head: e61e66cb0937fffa81d94440cde9495e32358ebe. `scripts/check.sh` passes at this head (`check.sh: PASS e61e66c...`).

Known risk checked: the interrupted reverse after a failed health check is resolved as a reverse. `Scanner::line` sets `apply_ok` from `outputs.apply.ok == true` on an `outcome` apply, and `Scanner::finish` maps an `outcome` apply `failed` with `apply_ok` to `Open::Unsettled("reverse")` (crates/gateway/src/recover.rs:141-146). The unit test covers it (plan `p9` in `the_scan_finds_the_unsettled_plans`), and so does the settled stop-before-apply case (`p10`). The stop paths in `fix_flow::approve` write `outputs.apply` only after an `ok` apply, so the scan and the flow agree.

Other checks that found no defect: the stop flag is checked under the plan-table lock in `start_approve` and `Reservation::insert`, and `approve` reads it before the apply, before each health check and before `confirm`. `Gateway::control` holds its own mutex from the line write through the flag change. A failed write returns `record_failed` before the flag changes. `start_reverse` returns the plan from before the move, so `reverse` passes `timer_armed` for an `unknown` plan. Recovery runs before `bind`, and a read or write failure exits through `fail` with the documented journal text. The packaged unit is `Type=simple`, so a slow recovery read gets no start timeout. The `control` kind is added to the crate, to `verify_chain.py` and to its shell test. The docs (agents.md, evidence-schema.md, the README and the design) match the code. The writing audit lists all three changed user-facing documents, with each of the three skills.

[P3] docs/designs/seawall.md, the `fix_approve` bullet (around line 279): "The first three are checked under the lock, the next three with no lock held" now follows a list that starts with `stopped`, so "the first three" no longer names `unknown_plan`, `plan_expired` and `plan_not_pending`. Fix: name them, for example "`stopped` is checked first, then `unknown_plan`, `plan_expired` and `plan_not_pending` under the lock, ...".

[P3] crates/gateway/src/recover.rs:214-217 (`resolve`): an open plan with no `target` gets the reason `no_target`. The reason lists in docs/agents.md ("Recovery at start") and docs/evidence-schema.md ("Recovered outcome lines") do not name it. Every fix line that the gateway writes has a target, so this happens only on a hand-edited record. Fix: add `no_target` to the list in agents.md, or leave a code comment that says the case cannot come from the gateway.

### Triage

*   [1] [P3] PROPOSE FIX (deferred to followups.md). Confirmed: in docs/designs/seawall.md, the `fix_approve` bullet lists `stopped` first, so "the first three are checked under the lock" no longer names `unknown_plan`, `plan_expired` and `plan_not_pending`. The round passed, and a change after the reviewed head needs a new round, so the fix goes to followups.md.
*   [2] [P3] PROPOSE FIX (deferred to followups.md). Confirmed: `resolve` in crates/gateway/src/recover.rs returns the reason `no_target` for an open plan with no target, and neither docs/agents.md nor docs/evidence-schema.md names it. Only a hand-edited record can cause it. The fix goes to followups.md for the same reason.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: f8906e450b1236c14c542fc65a40302f4cf610d4

[✅ LGTM]

Reviewed head: f8906e450b1236c14c542fc65a40302f4cf610d4. Scope: the fixes since e61e66cb0937fffa81d94440cde9495e32358ebe only (docs/agents.md, and the records code-review.md, diff-review.md, egm_lite_checklist.md and followups.md).

Checked with no defect found:
- docs/agents.md:462 ("The resume operation"). The new sentence, "the response is `record_failed` and the stop state does not change", matches `Gateway::control` in crates/gateway/src/main.rs (lines 639-659). That function returns `record_failed()` when `self.write(...)` gives `None`, before `self.plans.stop()` or `self.plans.resume()` runs. It also matches the design's Stop bullet in docs/designs/seawall.md:290: "A failed write is `record_failed` and does not change the flag".
- The writing audit (rule 18) has an entry for the edited sentence in docs/agents.md, with all three skills. The edit changes no command, path or link.
- followups.md holds the two round-1 P3 findings and the deferred code-review nit. Each follow-up states the defect and a fix, and these match the code-review.md triage. The checklist's "## Code-review fixes" and "## Handoff" sections agree with the diff.
- The change adds no code and no dependency.

[P3] docs/agents.md:458 ("The stop operation"): "When the write fails, the response is `record_failed` and the gateway is not stopped." This is the mirror of the resume sentence that the code review fixed. The text is wrong for a `stop` of a gateway that is already stopped: `Gateway::control` leaves the flag as it was, so that gateway stays stopped. Fix: use the same wording as the resume sentence, "When the write fails, the response is `record_failed` and the stop state does not change". Another way is to record it in followups.md.

### Triage

*   [1] [P3] PROPOSE FIX (deferred to followups.md). Confirmed: `Gateway::control` in crates/gateway/src/main.rs returns `record_failed()` before it changes the flag, so a `stop` of a gateway that is already stopped leaves it stopped, and "the gateway is not stopped" in docs/agents.md ("The stop operation") is wrong for that case. The round passed, and a change after the reviewed head needs a new round, so the fix goes to followups.md.

Final verdict: LGTM
