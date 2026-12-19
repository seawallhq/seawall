# Code review: TEST-2370

The built-in `code-review` skill ran as `code-review medium 58`. The skill ran forked and returned no text: the Skill tool result held only a note that the skill ended without a final reply. The output below comes from the skill's instructions run again at level medium, on pull request #58 and its head `5c16bd11f1d1b26e8752bc0ff1341f3e2d32bc79`, by the agent of this step. The instructions were read from the forked run's prompt. That prompt was headed "high effort" although the skill was started at level medium, and it was followed as written. The instructions ask for the four finder angles inline, with no subagents, so this one agent ran them all. The output holds no local absolute path, so nothing in it is replaced.

```json
[
  {
    "file": "crates/protocol/src/plan_block.rs",
    "line": 69,
    "summary": "A plan with no guard delay cannot be written as a plan block. `PlanBlock.guard` is a `u64`, and `parse` requires `guard` to pass `valid_guard_delay` (30 to 3600, line 154), while the helper's `apply` takes the guard delay as optional and the gateway sets `guard_delay` to `None` for every step that is not `reachability_affecting()` (crates/gateway/src/fix_flow.rs line 196), such as `account_lock`. The design gives every step a guard only from CL7. Fix: make `guard` an `Option<u64>` written `guard -` when there is none, as `args -` is, and say so in the plan block of docs/designs/check_library.md (line 281).",
    "failure_scenario": "After CL1 task 4 sets `SIGNED_PLANS_REQUIRED = true`, the gateway builds the block for an `account_lock` plan at `fix_plan`. The plan has no guard delay, so it has no value for `guard` that `to_bytes` accepts: the block cannot be made, no approver can sign it, and the helper refuses every unguarded step with `signature_missing` or `plan_mismatch` until CL7.",
    "severity": "important"
  },
  {
    "file": "crates/protocol/src/sshsig.rs",
    "line": 136,
    "summary": "The approvers file accepts a key that can never verify a signature. `PublicKey::from_blob` takes any 32 bytes as the Ed25519 key and never checks that they decode as a point, so `parse` of crates/protocol/src/parse/approvers.rs returns the key and `approver_keys` lists it with a fingerprint, while `check` refuses every signature by it at `VerifyingKey::from_bytes`. Fix: in `from_blob`, return `None` when `VerifyingKey::from_bytes(&key)` fails, so such a line makes the file `invalid bad_line`.",
    "failure_scenario": "An operator enrolls a line whose base64 key was damaged in a copy so that its 32 bytes are not a curve point. `approver_keys` prints `alice SHA256:...` and `seawall scope check` reports the key as enrolled, but every plan alice signs is refused with `signature_invalid`, which points at the signature instead of the enrollment.",
    "severity": "nit"
  }
]
```

## Triage

The findings are numbered [1] and [2] in the order of the output. Each was checked against the pull request head `5c16bd11f1d1b26e8752bc0ff1341f3e2d32bc79`. [1] is `important` and blocks. [2] is a `nit`.

*   [1] important, `crates/protocol/src/plan_block.rs` line 69: fix. Confirmed: `PlanBlock.guard` is `u64` and `parse` checks `valid_guard_delay(guard)` at line 154, so no block without a guard delay parses, and `to_bytes` returns `PlanError` for one whose guard is out of 30 to 3600. The helper's `apply` takes `<plan id> [<guard delay>]` (crates/helper/src/lib.rs line 52), and `Plan::new` in crates/gateway/src/fix_flow.rs (lines 196 to 199) gives a guard delay only to a reachability-affecting step, so `account_lock` plans have none. The design's rule 6 of "Rules of the helper" asks for a signed block from CL1 and a guard delay for every step only from CL7, so between CL1 task 4 and CL7 the block must carry "no guard". The fix: `guard: Option<u64>`, written and parsed as `guard -` for `None`, the same form as `args -`, with tests for both forms, and the plan block of docs/designs/check_library.md (line 281) and the crate README changed to say `guard <guard delay in seconds, or ->`.

*   [2] nit, `crates/protocol/src/sshsig.rs` line 136: fix. Confirmed: `from_blob` keeps any 32 bytes, and only `check` calls `VerifyingKey::from_bytes`, so a key line with a non-point key is enrolled and listed, and every signature by it is `signature_invalid`. Trivial: one `VerifyingKey::from_bytes(&key).ok()?` in `from_blob`, and one refused key line in the approvers tests.

To fix: [1], [2]. Follow-ups: none. Contested: none. No `important` finding is contested.

Blocking issues: none
