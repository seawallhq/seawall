# Code review: TEST-2358

> Note: the code-review skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #45 at head `a2ce2ef1c56a42d23bc93fa81878499118af0c22`. The instructions run their finder angles inline and call for no subagents, so the whole review ran in this one agent. The output holds no local absolute path, so nothing was replaced.

## Output

```json
[
  {
    "file": "crates/checks/tests/format_tests.rs",
    "line": 705,
    "summary": "Nothing checks any more that the shell helper still in use agrees with the Rust lists. The PR deletes `one_list_matches_the_helper` with its parsers `helper_facts`, `helper_steps` and `helper_accounts`, but `helper/seawall-helper` stays the deployed helper until CL0 task 8, so it is still a second copy of the facts, step types and account list. Fix: keep a test that compares `helper/seawall-helper` with `FACTS`, `STEP_TYPES` and `ACCOUNTS` until task 8 retires the shell helper, or check that nothing changes these lists before task 8.",
    "failure_scenario": "Before task 8, someone adds an account to `protocol::tables::ACCOUNTS` or renames a fact arm in `helper/seawall-helper`. `crates/checks`, the gateway and the executor (which now refuses any `account_lock` account outside `ACCOUNTS`) accept the Rust name and every Rust test passes, while on a real target the shell helper refuses the request with exit 64 (`helper_refused`). `helper/tests/refused_input.sh` tries only a few hard-coded names and does not compare against the Rust lists.",
    "severity": "nit"
  }
]
```

## Triage

1.  [nit] `crates/checks/tests/format_tests.rs:705`: no test compares `helper/seawall-helper` with the Rust lists any more. CONTEST. Evidence:
    *   `docs/designs/check_library.md` CL0 task 4 (line 1003) names this deletion: "`one_list_matches_the_helper` and `one_list_matches_the_gateway` are deleted", and marks the task **Atomic**. Line 236 says that `crates/protocol` "replaces the first slice's tests that held four copies of the lists equal". Keeping the test would go against the task as designed.
    *   The gap lasts only until CL0 task 8, which deletes `helper/seawall-helper` and `helper/tests/refused_input.sh` (line 1007). Tasks 5 to 7 do not touch the shell helper (checklist, "Out of scope": `helper/seawall-helper` and `helper/tests/refused_input.sh` stay as they are until task 8). New step types and tables come in CL3 (line 462), after task 8, so no planned change edits these lists while both copies exist.
    *   At this head the lists agree: the deleted test passed on `main`, this PR changes neither `helper/seawall-helper` nor the values of the lists (they moved unchanged to `crates/protocol`), and `cargo test --locked -p checks -p protocol -p executor -p gateway` passes at `a2ce2ef`.
    *   The finding is a missing check, not a defect that a user can hit at this head, so it is not blocking.

Findings: 1 (1 nit, contested). No finding is marked to fix. No important finding.

Blocking issues: none
