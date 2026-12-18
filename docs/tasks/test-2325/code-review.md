# Code review: TEST-2325

Note: the `code-review` skill was run with the Skill tool as `code-review medium 22` on pull request #22, head `261932ce5a2134eddca638869f6385f542b610d4`. The skill ran forked and returned no text: its transcript ends with no review reply. The output below comes from the skill's instructions run again at level medium in this one agent. The instructions were read from the forked run's transcript, and they name the high-effort procedure ("high effort → 4 inline angles (bugs + conventions) → dedup (no verify) → ≤10 findings"), although level medium was requested. The instructions start no subagents for the finder angles, and all four angles ran in this agent. The repository has no CLAUDE.md, so the conventions angle found nothing. The output holds no local absolute paths, so no path was replaced.

## Output

```json
[
  {
    "file": "docs/threat-model.md",
    "line": 54,
    "summary": "An operator reads that the record files are always created with mode 0644 and that the install sets the record folder's mode, but neither holds in M0. The last bullet of \"Limits found in M0\" states 0644 as a fixed value, while crates/evidence/src/writer.rs line 136 opens the files with the default mode, so the mode follows the gateway's umask (0644 only under umask 022), and no M0 install step sets the record folder's mode. Fix: say that the run saw 0644 under the default umask, that no M0 step sets the folder mode yet, and that the operator keeps the record folder at 0700 owned by `seawall-gw` until the follow-up settles it.",
    "failure_scenario": "The gateway runs under umask 077: the record files come out 0600, not 0644 as the page says. Under umask 022 with a record folder of mode 0755, which no M0 step prevents, any local user can read the record, while the page says the install handles it.",
    "severity": "nit"
  },
  {
    "file": "docs/m0-answers.md",
    "line": 98,
    "summary": "The memory figure names the wrong number of checks. The first bullet of \"The smallest machine that runs the tool\" says `VmHWM` was read after the first `scope_check` and three more checks, but the range run made four more: `--json scope check`, `scope check debian-clean`, `scope check debian-planted` and its `--json` form, which the record's 11 lines (4 + 4 + 1 + 1 + 1) confirm. Fix: write \"four more checks\".",
    "failure_scenario": "A later milestone repeats the measurement with three more checks, as the page says, and compares a different workload against 4156 kB.",
    "severity": "nit"
  }
]
```

## Triage

*   [nit] docs/threat-model.md line 54, record file mode: follow-up, no change here. The finding holds: crates/evidence/src/writer.rs line 136 opens the record files with the default mode, so the mode follows the umask, and no M0 step sets the record folder's mode. The fix is a rewording of a security limit that depends on the packaging task's choice, so it is not trivial. docs/tasks/test-2325/followups.md already holds it, from the range run and from diff review round 1.
*   [nit] docs/m0-answers.md line 98, "three more checks": fix. The range run section of the checklist lists four requests after the first `scope check`, and the record's 11 lines confirm it. The fix is one word and clearly right. It is in docs/tasks/test-2325/followups.md from diff review round 1, and this fix settles that entry.

Blocking issues: none
