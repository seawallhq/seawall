# Code review: TEST-2356

Note: the code-review skill ran forked and returned no text ("this skill ended without a final reply"). The output below comes from its instructions run again at level medium on pull request #44, head 24fca96c95ae534f31a1c0c1fc867e078f62a0a7. The instructions that could be read were those of the forked run, whose header names high effort; they were followed as written, at level medium. They call for finder angles in one context and no subagents, so this one agent ran all four angles (line-by-line scan, removed-behavior auditor, cross-file tracer, conventions) and the dedup itself. The output holds no local absolute path, so no path was replaced.

Reviewed head: 24fca96c95ae534f31a1c0c1fc867e078f62a0a7

## Output

```json
[
  {
    "file": "crates/protocol/src/facts.rs",
    "line": 75,
    "summary": "When `pending` prints `none`, a reader cannot tell whether no plan is pending or one plan with the id `none` is pending. `ValueForm::PlanIdsOrNone` takes `none` as the empty marker, and `valid_plan_id(\"none\")` is true, so `none` is also a valid plan id. Fix: reserve `none` in `valid_plan_id` (and in the plan id form of seawall.md, \"The helper\"), or give `pending` an empty marker that is not a valid plan id.",
    "failure_scenario": "A plan with the id `none` is applied with a guard delay, and the target reboots inside the delay. `inspect pending` prints `none`. Every consumer of `Fact::Pending` reads that as nothing pending, so the saved state left on the target is never reported or reversed. The same rule is in `crates/checks/src/lib.rs` (`can_print` and `valid_finding`) and `crates/gateway/src/recover.rs` `parse_pending`, so this pull request copies it and does not add it.",
    "severity": "pre_existing"
  },
  {
    "file": "crates/protocol/src/debver.rs",
    "line": 10,
    "summary": "`valid_debian_version` accepts an epoch with a leading sign, such as `+1:2.0-1`. The epoch check is `e.parse::<u32>().is_ok()`, and Rust's integer parse accepts a leading `+`. The design says the epoch is a decimal, and dpkg refuses a signed epoch. Fix: also require `e.bytes().all(|c| c.is_ascii_digit())`, as `valid_port` and `valid_guard_delay` do, and add `+1:2.0-1` to the refused cases of tests/debver_tests.rs.",
    "failure_scenario": "The helper prints `+1:2.36-9` for `package_version`, or a check file's `detect.below` holds that value. `Fact::PackageVersion.can_print` and the fixed-version check accept it where they should refuse it as `unexpected_value`, and `compare_debian_versions` compares it as epoch 1. The same code is in `crates/checks/src/lib.rs` line 1046, so the bug is copied, not added.",
    "severity": "pre_existing"
  },
  {
    "file": "crates/protocol/src/args.rs",
    "line": 30,
    "summary": "The stderr line of a count error is ungrammatical when one word is expected: `ArgError::Count` prints `takes 1 arguments, got 2`. It happens for every fact and step type that takes one word (`account_state`, `listening`, `package_version`, `account_lock`). Fix: print `argument` when `expected == 1`, and update `errors_name_the_position_only` in tests/args_tests.rs to match.",
    "failure_scenario": "`apply account_lock admin extra p1` gives the refusal line `takes 1 arguments, got 2`. Wording only; the exit code and the refusal are right.",
    "severity": "nit"
  },
  {
    "file": "crates/README.md",
    "line": 14,
    "summary": "The paragraph under the crate table says the design sections are in docs/designs/seawall.md, but the new `protocol/` row names \"The Rust helper\" of check_library.md. Fix: \"The design sections are in docs/designs/seawall.md, except where a row links another design.\"",
    "failure_scenario": "A reader follows the paragraph to seawall.md to find the protocol crate's design section, which is in check_library.md. AGENTS.md rule 18: \"A task that changes behavior updates, in the same pull request, every document that describes it.\"",
    "severity": "nit"
  }
]
```

## Triage

*   Finding 1 (pre_existing), crates/protocol/src/facts.rs line 75, `none` is both the empty marker of `pending` and a valid plan id: follow-up. The finding holds: `valid_plan_id("none")` is true (tests/args_tests.rs asserts `none` among the good ids), and `PlanIdsOrNone` returns true for `none` before it reads lines. The pull request copies this rule from `crates/checks/src/lib.rs` and does not add it. The fix changes the plan id form that seawall.md, "The helper", defines and that `helper/seawall-helper` and the executor check, so it is not trivial. It goes to followups.md.
*   Finding 2 (pre_existing), crates/protocol/src/debver.rs line 10, a signed epoch passes: fix. The finding holds: Rust's `u32::from_str` accepts a leading `+`, and the epoch check has no digit test. The body is byte for byte `crates/checks/src/lib.rs` line 1046, so the bug predates the change. The fix is one added condition and one refused test case, and it is clearly right under the design ("The epoch is a decimal") and deb-version(7), so it is trivial and marked to fix. `crates/checks` keeps its copy until CL0 task 4 switches it to this crate.
*   Finding 3 (nit), crates/protocol/src/args.rs line 30, "takes 1 arguments": fix. It is the [P3] of diff review round 1, deferred to followups.md only because the round had passed (rule 5). The code-review fixes get a fix-diff round anyway (rule 16), and the fix is one conditional word and one test line, so it is trivial and marked to fix. The fix step removes the entry from followups.md.
*   Finding 4 (nit), crates/README.md line 14, the paragraph that names only seawall.md: fix. It is the second [P3] of diff review round 1, deferred for the same reason. The fix is one sentence of wording, so it is trivial and marked to fix. crates/README.md is a user-facing document, so the fix updates its writing audit entry, and the fix step removes the entry from followups.md.

Checked and found sound: every copied function of args.rs and debver.rs is the same as `crates/checks/src/lib.rs` on main, except `valid_plan_id`, which now refuses a leading digit as seawall.md "The helper" and the executor's copy say; `compare_part` matches dpkg's `verrevcmp`, including the case of a digit against a non-digit; the IPv4 and IPv6 host-bit checks are right at the prefix edges (no prefix, /32, /128); `HelperSums::parse` reports the right line and reason for each refused form; no crate depends on `protocol` yet, so no call site changes; `cargo test -p protocol --locked` passes (29 tests).

Blocking issues: none
