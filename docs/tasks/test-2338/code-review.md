# Code review: test-2338

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #26 at head `2310ea6b123d45c3f302d8e3854aad4590a44d00`. The instructions were read from the forked run's prompt, which is headed "high effort" and asks for 4 finder angles run inline and a dedup with no verify. They start no subagents, so this one agent ran every angle itself. One local absolute path in the output, a temporary folder in the example of finding 3, is replaced with the placeholder `<tmp>`, in backticks so that Markdown does not read it as an HTML tag.

Pull request: #26
Head: `2310ea6b123d45c3f302d8e3854aad4590a44d00`

```json
[
  {
    "file": "docs/designs/seawall.md",
    "line": 248,
    "summary": "The record's list of `check_failed` reasons for a `check` line does not name the two reasons that this change adds. The \"Check files\" text (line 204) now says a `package_version` state is `check_failed` with the reason `no_distribution` or `unknown_distribution`, but the scope_check bullet at line 248 still lists only `read_key_invalid`, `unreachable`, `cannot_read`, `helper_refused` and `helper_failed`. The crate's `CheckFailed::as_str` in crates/checks/src/lib.rs also returns `read_failed`, `unexpected_value` and `argument_not_in_file`, which the design names nowhere. Fix: add `no_distribution` and `unknown_distribution` to the list at line 248, and say which crate reasons map onto which record reasons.",
    "failure_scenario": "AGENTS.md rule 18: \"A task that changes behavior updates, in the same pull request, every document that describes it.\" A reader of the record section, or the task that wires `CheckFailed` into the gateway, takes line 248 as the closed list and finds no `no_distribution` or `unknown_distribution` there, although line 204 of the same design gives them.",
    "severity": "nit",
    "category": "conventions"
  },
  {
    "file": "helper/seawall-helper",
    "line": 915,
    "summary": "The helper has a seventh fact, `os_release`, but the table \"The command behind each fact and each step type\" in docs/m0-answers.md still lists six facts with their commands. A reader of that page does not learn that the helper reads `/etc/os-release` with awk. Fix: add a row for `os_release`, or say that the table covers only the facts of the M0 runs.",
    "failure_scenario": "AGENTS.md rule 18: \"A task that changes behavior updates, in the same pull request, every document that describes it.\" docs/m0-answers.md lists each helper fact and the command behind it, and `os_release` is missing.",
    "severity": "nit",
    "category": "conventions"
  },
  {
    "file": "scripts/tests/test_helper_os_release.sh",
    "line": 19,
    "summary": "The test can fail for a reason that has nothing to do with the parser. The sed command that writes the helper copy puts `$scratch` into the replacement unescaped, so a `TMPDIR` that holds `|` or `&` breaks the copy: `&` inserts the matched text and `|` ends the s command. Fix: after the sed, check with grep that the copy has the line `os_release_file=$scratch/os-release`, and fail with a clear message when it does not.",
    "failure_scenario": "TMPDIR=`<tmp>`/a&b → the copy gets os_release_file=`<tmp>`/a<matched line>b/os-release → every `reads` case fails with exit 1, and check.sh reports a FAIL of the parser test.",
    "severity": "nit",
    "category": "test-coverage"
  }
]
```

## Triage

Evidence gathered at head `2310ea6b123d45c3f302d8e3854aad4590a44d00`: `cargo test -p checks -p gateway` passes (96 tests), and `bash scripts/tests/test_helper_os_release.sh` passes 10 cases. No finding is `important`, so none is blocking.

1.  Finding 1 (nit, docs/designs/seawall.md:248): fix. Confirmed: line 204 names `no_distribution` and `unknown_distribution`, and the record reason list at line 248 does not. The fix is trivial: add the two reasons to line 248, with the `CheckFailed` reasons of the crate mapped onto the record reasons.
2.  Finding 2 (nit, helper/seawall-helper:915): not trivial, so it goes to followups.md. docs/m0-answers.md answers the M0 questions from named runs (TEST-2318 to TEST-2325), and no M0 run read `os_release`. A row needs a decision first: record a command that no M0 run checked, or say that the table covers the M0 facts only.
3.  Finding 3 (nit, scripts/tests/test_helper_os_release.sh:19): fix. Confirmed: the replacement holds `$scratch` unescaped. The fix is trivial: one grep after the sed that fails when the copy lacks `os_release_file=$scratch/os-release`.

To fix: findings 1 and 3. Contested: none.

Blocking issues: none
