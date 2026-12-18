# Diff review: TEST-2339

## Round 1

Reviewed head: ce063a7588f555a23cd25404b0be5baf521c2d0f

[✅ LGTM]

[P3] docs/tasks/test-2339/egm_lite_checklist.md, section "The operation `check`", bullet on a scope file with no target: it still says the response gives `"results":[]`, while the code (crates/gateway/src/main.rs, `check` calling `no_target(..., "lines")`), docs/agents.md "The check operation" and the design's `check` bullet give `"lines":[]`. Only the Handoff notes the change. Fix: change the checklist bullet to `"lines":[]` so the record matches the code.

[P3] crates/gateway/src/check_flow.rs, test `a_failed_read_gives_its_reason_and_detail`, the comment "guest is a finding, and the other accounts are unread": the fake does read the other accounts. Each read gives `cannot_read` because the fake has no reply for it, and the assertions on `admin` rely on that. Fix: say "the other accounts fail with cannot_read".

[P3] crates/gateway/tests/gateway_tests.rs, `check_lines`: it checks only that each response entry's `fingerprint` is a string, and that the last one equals the chain head. It does not check that entry i carries the fingerprint of record line i. Fix: compute the SHA-256 of each record line, or compare with `prev` of the next line, and assert that it equals the entry's `fingerprint`.

### Triage

*   [1] [P3] PROPOSE FIX. Trivial and clearly right, and in the records folder. Evidence: the checklist line 23 says `"results":[]`, while the Handoff (line 97) and the response form of the checklist give `"lines":[]`. Fixed in the checklist: the bullet now says `"lines":[]`.
*   [2] [P3] PROPOSE FIX. Evidence: crates/gateway/src/check_flow.rs line 368 says "the other accounts are unread", and the test relies on their `cannot_read` reads. The fix is in code after the reviewed head, so it goes to followups.md.
*   [3] [P3] PROPOSE FIX. Evidence: crates/gateway/tests/gateway_tests.rs `check_lines` (line 980) asserts only `entry["fingerprint"].is_string()` (line 999) and the last fingerprint (lines 1002 and 1003). The fix is in code after the reviewed head, so it goes to followups.md.

Final verdict: LGTM
