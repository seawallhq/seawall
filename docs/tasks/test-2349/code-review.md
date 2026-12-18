# Code review: TEST-2349

Pull request #40, reviewed head: 9a6042c2630487499487b511c7ff2c68af4be8f5

Run: `code-review medium 40`. The output below is verbatim.

```json
[
  {
    "file": "crates/cli/src/uninstall.rs",
    "line": 333,
    "summary": "When `seawall uninstall` fails partway, it prints neither the target names nor the commands to run on each target, and a second run cannot recover the names. The `uninstall_failed` branch returns only the `removed` lines. `/etc/seawall/` (with `scope.toml`) is removed early in `Removal::run`, so if a later step fails (`chown`, `userdel` or `groupdel`), the rerun finds no scope file and prints no `target:` lines. Fix: also add the `placed`, `target:` and `on each target:` lines to the failure outcome, or move the scope file's removal after every step that can fail.",
    "failure_scenario": "`userdel seawall-exec` fails because a stray process is still running. Run 1 has already removed /etc/seawall and prints only `removed ...` lines. The operator fixes the cause and reruns. Run 2 finds no scope file, so it lists no targets, and the operator never learns which hosts still have seawall-read, seawall-write, the helper and sudoers on them.",
    "severity": "important"
  }
]
```

## Triage

1.  [important] crates/cli/src/uninstall.rs:333, the `uninstall_failed` branch of `uninstall` prints no `target:` lines and no `on each target:` lines. FIX. Confirmed at the reviewed head: `Removal::run` removes `etc/seawall/` (with `scope.toml`) before `chown`, `userdel` and `groupdel`, and the `Err(detail)` arm returns an outcome with only `removed` in its JSON and only the `removed` lines. `scope_targets` already read the names before the removal, so the failure path holds them and drops them. A rerun reads no scope file, so it prints no target names. The test `uninstall_stops_at_a_failed_command_and_a_second_run_goes_on` fails at `userdel`, which is this case. Fix: on the `uninstall_failed` path, also add the `placed` lines, the `target:` lines, the `on each target:` lines and their JSON keys (`placed`, `targets`, `target_commands`, `record_error`, `scope_error`), and extend that test to check them. Diff review round 1 rated the same gap [P3] and sent it to followups.md; the fix also closes that follow-up.

Blocking issues: none
