# Code review: TEST-2364

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, read from the forked run and run again at level medium on pull request #53 at head 19abf5f36d8536aa2746942f47cec32f49761060. Those instructions start with a "high effort" line, and they were followed as written. They ask for finder angles in one context and no subagents, so this one agent ran them all. No local absolute path needed to be replaced in the output.

## Output

```json
[
  {
    "file": "crates/range-test/src/main.rs",
    "line": 82,
    "summary": "A run folder whose `scope.toml`, `read_key` or `write_key` is a directory passes the usage check, so the run fails later with exit 1 instead of the usage error with exit 2 that the README promises. `check_run_folder` only calls `File::open`, which succeeds on a directory on Linux. Fix: also require `std::fs::metadata(&path)?.is_file()`, or drop \"readable file\" from the exit-2 row of `crates/range-test/README.md`.",
    "failure_scenario": "`<dir>/run/write_key` is a directory → `check_run_folder` returns Ok → `load_key` fails inside `refused_forced` → `FAIL refused-forced` and exit 1, not the usage line and exit 2 of README line 23.",
    "severity": "nit"
  },
  {
    "file": "AGENTS.md",
    "line": 77,
    "summary": "AGENTS.md now understates what the integration test stubs: it says `scripts/tests/test_check_integration.sh` checks both steps \"with stub range scripts\", but this change makes the test also put a stub `cargo` first on PATH for the `range-test` step. The sentence at line 77 was left as it was. Fix: write \"with stub range scripts and a stub `cargo`\".",
    "failure_scenario": "A reader of AGENTS.md \"The integration check\" expects only the range scripts to be stubbed and does not know that the test replaces `cargo` on PATH, against AGENTS.md rule 18 (documentation is part of the change).",
    "severity": "nit"
  }
]
```

## Triage

1.  **[nit] `crates/range-test/src/main.rs` line 82, a directory passes `check_run_folder`.** Fix. Evidence: `check_run_folder` (lines 79 to 86) only calls `std::fs::File::open`, and on Linux `open(2)` with `O_RDONLY` succeeds on a directory. `crates/range-test/README.md` line 23 promises exit 2 when the run folder "lacks a readable `scope.toml`, `read_key` or `write_key`". The fix is trivial: add an `is_file()` check and one assertion to the unit test `a_run_folder_needs_its_three_files`. It also closes the P3 entry of diff review round 1, finding [3], in `followups.md`.
2.  **[nit] `AGENTS.md` line 77, the test also stubs `cargo`.** Fix. Evidence: `scripts/tests/test_check_integration.sh` now writes `$tmp/bin/cargo` and runs the script with `PATH="$tmp/bin:$PATH"`, while `AGENTS.md` line 77 still says "with stub range scripts". The fix is trivial: one changed phrase. It also closes the P3 entry of diff review round 1, finding [2], in `followups.md`.

Both fixes change files outside the records folder, so they need the fix-diff round of rule 16.

Blocking issues: none
