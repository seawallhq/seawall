# Code review: TEST-2336

Note: the code-review skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #23 (head b6ad8d409c88aaf31898db1e2f1b7ac16ecfab0c). The instructions say to run the finder angles in one context and start no subagents, so one agent ran all of them. No local absolute path needed replacing, so no path in the output below was changed.

## Output

```json
[
  {
    "file": "README.md",
    "line": 40,
    "summary": "A reader learns that `seawall scope check` always checks every target. README.md line 40 says it asks the gateway \"to check each target over SSH\", but the command also takes one target name (`scope check [<name>]`, crates/cli/src/main.rs line 95). Fix: \"asks the gateway to check each target, or the one named, over SSH\".",
    "failure_scenario": "An operator who wants to check one new target reads the README, does not learn about the optional name, and checks all 20 targets, waiting up to the 660-second read timeout.",
    "severity": "nit"
  },
  {
    "file": "README.md",
    "line": 44,
    "summary": "The section can read as a contradiction. Line 43 lists the helper's `apply` mode, which applies a fix step on a target, as an M0 part, and line 44 says the tool does not yet fix weaknesses. Fix: say that the command line does not yet run checks or fixes, for example \"The command line does not yet check targets for weaknesses or fix them\".",
    "failure_scenario": "A reader sees `apply` in the list of M0 parts and then reads that the tool does not fix weaknesses, and cannot tell whether fixes exist in M0.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] nit, README.md line 40: real, and the same finding as the P3 of diff review round 1. It is already in `followups.md`. Not marked to fix: the wording is small, but a change to README.md now needs a fix-diff round (rule 16) and an update of the writing audit entry (rule 18), and the current text is correct for the default use. Stays in `followups.md`.
*   [2] nit, README.md line 44: real as a reading risk. Evidence: helper/seawall-helper line 6 to 10 has `apply`, `confirm` and `reverse`, and crates/cli/src/main.rs has no command that runs them, so "the tool" means the command line here. The text is not wrong, so the fix goes to `followups.md` for the same reasons as [1].

No finding is marked to fix and none is contested.

Blocking issues: none
