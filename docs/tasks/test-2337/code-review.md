# Code review: TEST-2337

## Round 1

Pull request: #24
Reviewed head: d0105671173c2df8413ddff6ef64f2a64be6e299
Level: medium

```json
[
  {
    "file": "crates/checks/src/lib.rs",
    "line": 571,
    "summary": "A reversible check file is accepted even when its `detect.finding` is a value that its fix does not change. `check_fix` only checks that `step.fact() == detect.fact`, and `CheckFile::plan` then builds an apply plan for such a file. Fix: in `check_fix`, require the finding that each step repairs (`enabled` for `ssh_disable_password_login`, `unlocked` for `account_lock`, a `non-local firewall=allowed`/`restricted` value for `firewall_restrict_port`) and return `BadFinding` or `StepMismatch` for any other value.",
    "failure_scenario": "A file with fact `account_state`, `finding = \"absent\"`, `step = \"account_lock\"` and health `ssh_reconnect` parses. When `pi` reads `absent`, the state is `Finding` and `plan(Some(\"pi\"))` asks to lock an account that does not exist, so the helper's apply fails. In the same way, `finding = \"disabled\"` with `ssh_disable_password_login` plans a reachability-affecting change on a target that is already fixed, and `finding = \"not-listening\"` with `firewall_restrict_port` adds a firewall rule for a closed port.",
    "severity": "important"
  },
  {
    "file": "crates/checks/src/lib.rs",
    "line": 670,
    "summary": "For `pending`, a plan named in `detect.finding` is reported `clean` whenever any other plan is also pending. `state` compares the whole multi-line value to the finding with `value == finding`. Fix: for `Fact::Pending`, set the state to `Finding` when any line of the value equals the finding. If exact equality is meant, say in the design that a `pending` check only fires when exactly one plan is pending.",
    "failure_scenario": "Check file: fact `pending`, `finding = \"p1\"`. The helper prints `p1\\np2` because two reverse timers are pending. `state(None, Ok(\"p1\\np2\"))` returns `Clean`, and the test `pending_states` asserts this, so the record says plan p1 is not pending while it is.",
    "severity": "important"
  }
]
```

### Triage

*   [1] [important] FIX: confirmed. `check_fix` in crates/checks/src/lib.rs (line 571) checks only `step.fact() == detect.fact`, and `check_detect` accepts any value that the fact can print (`valid_finding`). So a reversible file with `fact = "account_state"`, `finding = "absent"` and `step = "account_lock"` parses, `state(Some("pi"), Ok("absent"))` is `Finding`, and `plan(Some("pi"))` returns an `account_lock pi` plan for an account that does not exist. The "Finding when" column of the design's check file table names the one value that each fix repairs (`enabled`, `unlocked`, a non-local port that the firewall allows), but "Check files" does not make `crates/checks` refuse the other values. Fix: in `check_fix`, refuse with `BadFinding` a finding that the step does not repair: `ssh_disable_password_login` needs `enabled`, `account_lock` needs `unlocked`, and `firewall_restrict_port` needs `non-local firewall=allowed` or `non-local firewall=restricted`. Add the rule to "Check files" in docs/designs/seawall.md and a refusal test for each step in crates/checks/tests/format_tests.rs.
*   [2] [important] FIX: confirmed. `state` compares the whole value with `value == finding` (line 670), and the helper prints `pending` as one plan id per line. The test `pending_states` asserts `state(None, Ok("p1\np2")) == Clean`, so a check for plan `p1` reports `clean` while `p1` is pending. The design says only that the finding for `pending` is "`none` or one plan id", so it does not ask for exact equality on a list. Fix: for `Fact::Pending` with a plan id finding, the state is `Finding` when any line of the value equals the finding. `none` stays an exact match. Change the `p1\np2` assertion in `pending_states` to `Finding`, and say in "Check files" of the design that a plan id finding matches any line of `pending`.

Blocking issues: none
