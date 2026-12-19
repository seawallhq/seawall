# Code review of TEST-2369

Note: the `code-review` skill (`code-review medium 57`) ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #57 and its head by the agent that runs the code review. The instructions were read from the forked run's prompt; that prompt is headed "high effort", and the run followed it as given. The instructions forbid subagents for the finder angles, so all four angles ran in that one agent. The output held no local absolute paths, so no path was replaced and no backticks were added.

Reviewed head: 8b64c2c5cdcb03e08f29b7a0153966cca0951e88

```json
[
  {
    "file": "scripts/verify_chain.py",
    "line": 328,
    "summary": "Both edited scripts now end without a line feed, so tools that append or concatenate them, and editors that follow the repository's `.editorconfig` (`insert_final_newline = true`), see a changed last line. The diff shows \"\\ No newline at end of file\" on the last line of `scripts/verify_chain.py` (328) and of `scripts/tests/test_verify_chain.sh` (266); both files ended with one at the base. Fix: restore the final line feed in both files.",
    "failure_scenario": "A contributor opens either script in an editor that applies `.editorconfig`, saves without other edits, and the next diff shows a spurious change of the last line; `tail -c 1` of both files at head 8b64c2c prints `)` and `\"` instead of a line feed.",
    "severity": "nit"
  },
  {
    "file": "crates/evidence/tests/chain_tests.rs",
    "line": 819,
    "summary": "The test that promises the schema's reason table names every reason of `REASONS` searches the whole of `docs/evidence-schema.md`, so it still passes when a reason drops out of the table but appears elsewhere on the page. `the_schema_names_every_reason` checks `text.contains(\"`reason`\")` over the full file, and `stopped` (the `run` phase list), `helper_too_old` and `host_key_mismatch` (the Gate lines section) appear outside the table. Fix: restrict the search to the text from `## Reasons, version 2` to the next `## ` heading.",
    "failure_scenario": "A later edit deletes the `stopped` row from the \"Reasons, version 2\" table. `stopped` still appears in the `run` row of \"Fields in outputs, version 2\", so the test passes while the contract table no longer lists the reason.",
    "severity": "nit"
  },
  {
    "file": "crates/evidence/src/event.rs",
    "line": 145,
    "summary": "When a later slice raises `VERSION` to 3, the four new kinds stop existing in version 3 and every `run`, `read`, `exception` and `data_import` line it writes is refused. `Kind::exists_in` gives them `version == 2` while the version 1 kinds use `(MIN_VERSION..=VERSION)`. Fix: write `(2..=VERSION).contains(&version)`, or add a comment that a new version must extend this match.",
    "failure_scenario": "A future change sets `VERSION = 3` and writes a `run` line with `v` 3; `Writer::append` returns `StateNotAllowed` with \"kind run does not exist in version 3\" and the gateway cannot record runs.",
    "severity": "nit"
  }
]
```

## Triage

### Finding 1: scripts/verify_chain.py:328 and scripts/tests/test_verify_chain.sh:266, no final line feed (nit): fix

Decision: fix. The finding is a nit, and the fix is trivial, so it is marked to fix.

Evidence: the finding holds at this head.

* `tail -c 1` of `scripts/verify_chain.py` prints `)`, and of `scripts/tests/test_verify_chain.sh` prints `"`. Neither file ends with a line feed.
* `.editorconfig` sets `insert_final_newline = true` for every file, and the base of both files ends with a line feed.
* Diff review round 1 already wrote this finding to `followups.md`. Restoring the two line feeds is clearly right, so the code-review fix takes it and closes that follow-up.

Fix to make: add the final line feed to both files. Both are heavy paths, so the fix needs the fix-diff round of rule 16.

### Finding 2: crates/evidence/tests/chain_tests.rs:819, the reason test searches the whole page (nit): fix

Decision: fix. The finding is a nit, and the fix is a few lines in one test, so it is marked to fix.

Evidence: the finding holds at this head.

* `the_schema_names_every_reason` reads all of `docs/evidence-schema.md` and checks `text.contains` for each reason in backticks.
* Of the 35 reasons, all 35 are in the "Reasons, version 2" table, but `stopped`, `helper_too_old` and `host_key_mismatch` also appear outside it: `stopped` in the `run` phase list, and the other two in "Gate lines". A row removed for any of the three would not fail the test.
* `docs/evidence-schema.md` says "A test of the `evidence` crate checks that the table names every reason of `REASONS`", so the test does not check what the page says it checks.

Fix to make: cut `text` to the part from `## Reasons, version 2` to the next `\n## ` heading, and assert that the heading is found.

### Finding 3: crates/evidence/src/event.rs:145, `exists_in` pins the new kinds to version 2 (nit): follow-up

Decision: follow-up. The finding is a nit, and it is already recorded in `followups.md` from diff review round 1, so it is not written again.

Evidence: the finding holds for a future version, not for this change.

* `Kind::exists_in` gives `Kind::Run | Kind::Read | Kind::Exception | Kind::DataImport => version == 2`. With `VERSION = 2`, that equals `(2..=VERSION)`, so nothing fails today.
* The doc comment of `exists_in`, the "Kinds and states" table of `docs/evidence-schema.md` ("2 only") and `exists_in_follows_the_versions` all state "version 2 only". The fix changes that wording in three places and decides how version 3 treats these kinds, which belongs to the slice that adds version 3. So the fix is not trivial here.

Blocking issues: none
