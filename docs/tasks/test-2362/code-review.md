# Code review: TEST-2362

The built-in `code-review` skill ran as `code-review medium 50`. The skill ran forked and returned no text: the Skill tool result held only a note that the skill ended without a final reply. The output below comes from the skill's instructions run again at level medium, on pull request #50 and its head `e71284f32051afa6801a033320ca94f4cd09d22d`, by the agent of this step. The instructions were read from the forked run's prompt. That prompt was headed "high effort" although the skill was started at level medium, and it was followed as written. The instructions ask for the four finder angles inline, with no subagents, so none were needed. The output holds no local absolute path, so nothing in it is replaced.

```json
[
  {
    "file": "crates/gateway/src/main.rs",
    "line": 566,
    "summary": "When `fix_plan` refuses a target on the previous helper with `helper_too_old`, the refusal record's `expected` holds the same checksum as `installed`. The `(SumMatch::Previous(arch), GateUse::FixPlan)` arm of `helper_decision` fills `expected` from `sums.previous[arch]`, the line the installed checksum just matched. Fix: set `expected` to `scope::current_checksum(sums, arch)`, the helper to install, and update the unit test that asserts `expected: PREV_ARM`.",
    "failure_scenario": "A target runs the previous x86_64 helper and `fix_plan` is called. The record line is `{reason: helper_too_old, expected: <prev>, installed: <prev>}`. Both values are equal, so the operator learns nothing about which checksum the tool wants.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/main.rs",
    "line": 575,
    "summary": "A refusal for an unknown helper always names the x86_64 line as `expected`, also on an aarch64 target. `helper_decision` passes `Arch::X86_64` on `SumMatch::Unknown`, while docs/designs/check_library.md (CL0 \"Interfaces\") says the version 1 gate line keeps \"the current line of the target's architecture\". The executor and `ssh_reconnect` in the same change name both lines through `current_checksums_text`. Fix: record both current lines, as the executor does, or change the design text to say x86_64.",
    "failure_scenario": "An aarch64 target has a stale helper. `scope_check` writes `expected: <x86_64 hex>`. The operator compares it with the aarch64 binary, sees a mismatch they cannot explain, and may install the x86_64 binary.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/main.rs",
    "line": 1479,
    "summary": "The doc comment of `not_a_finding` now opens the doc of `gate_stopped_response`. The new function went in between the line \"The response of a `fix_plan` that found no finding for the argument.\" and `fn not_a_finding`, so rustdoc gives `gate_stopped_response` two contradictory sentences and `not_a_finding` none. Fix: move that line to sit directly above `fn not_a_finding`.",
    "failure_scenario": "IDE hovers and generated docs describe `gate_stopped_response` as the response for no finding, and show no doc for `not_a_finding`.",
    "severity": "nit"
  },
  {
    "file": "docs/agents.md",
    "line": 614,
    "summary": "The `fix_plan` section says the response when the gate stops the target is `{\"ok\":false,\"error\":\"not_a_finding\",\"lines\":[],...}`. The code answers through `gate_stopped_response` with one line (state `refused`, reason such as `helper_too_old`), and the new paragraph right below says so, so the section contradicts itself. Fix: show the one-line form, or say that `lines` holds the gate's response line.",
    "failure_scenario": "An agent follows the documented form and expects empty `lines` on a gate stop. It never reads `lines[0].reason == \"helper_too_old\"`, so it does not tell the person to install the current helper.",
    "severity": "nit"
  },
  {
    "file": "range/up.sh",
    "line": 342,
    "summary": "The new comment says the helper cannot go in `write_files` because \"a static binary of a few MiB does not fit the seed in base64\". The x86_64 binary that `helper-build` makes is about 570 KiB. range/README.md line 189 repeats the claim. Fix: give the real reason, or drop the size claim in both places.",
    "failure_scenario": "A maintainer trusts the comment, believes the binary is several MiB, and sizes the seed or judges a later change from a wrong figure.",
    "severity": "nit"
  },
  {
    "file": "helper/install.md",
    "line": 44,
    "summary": "The new install block runs the install even when the checksum check fails. `grep ... | sha256sum -c -` and `install ...` are separate lines with no `&&` and no `set -e`, so an operator who pastes the block installs a binary whose checksum is wrong, or installs nothing useful when `grep` finds no line. The prose after the block says to stop, but the commands have already run. Fix: join the two commands with `&&`, or put the install in an `if`.",
    "failure_scenario": "The operator copies a binary of another version into `helper/`, pastes the block, and `sha256sum -c` prints FAILED. The next line still installs that binary at /usr/local/sbin/seawall-helper, and every later `scope check` refuses the target.",
    "severity": "nit"
  },
  {
    "file": "helper/install.md",
    "line": 50,
    "summary": "\"Replace a shell helper\" comes after the install commands of step 3, but it says what to do before the binary replaces the shell helper. An operator who follows the steps in order installs the binary first and then reads that pending plans had to be confirmed or reversed with the shell helper. Fix: put the section, or a pointer to it, before the install block of step 3.",
    "failure_scenario": "An operator upgrades a target that has a pending plan from the shell helper. They run step 3 in order, the binary replaces the shell script, and the plan can no longer be confirmed or reversed with the shell helper as the section asks.",
    "severity": "nit"
  }
]
```

## Triage

The findings are numbered [1] to [7] in the order of the output. Each was checked against the pull request head `e71284f32051afa6801a033320ca94f4cd09d22d`. All seven are `nit`. No finding is `important`, so none blocks.

*   [1] nit, `crates/gateway/src/main.rs` line 566: contest. The code does what the design asks. docs/designs/check_library.md, CL0 "Interfaces" (line 990), says: "Version 1 gate lines keep `outputs.expected` as one hex string, the line that matched or else the current line of the target's architecture." For a previous helper, the line that matched is the previous line, which equals `installed`. docs/agents.md documents the same form (`"expected":"<the matched previous line>"`), and the reason `helper_too_old` already tells the operator to install the current helper. CL1's version 2 gate lines carry the object `{"current":{...},"previous":{...}}` (check_library.md, "Record"), which names every line. `helper/SHA256SUMS.previous` is empty until the first release (HS2), so no record can hold this line yet.

*   [2] nit, `crates/gateway/src/main.rs` line 575: contest. On `SumMatch::Unknown` the gate has only the installed checksum, which matches no line, so the target's architecture is not known and "the current line of the target's architecture" cannot be computed. The `HelperDecision::Refuse` doc comment states this, and docs/agents.md ("The scope_check operation") documents that `expected` is the `x86_64` line. The tests `scope_check_refuses_another_helper_checksum` and `check_refuses_another_helper_checksum` pin it. CL1's version 2 gate lines replace the string with the object of both lines and add `helper_arch`. Changing the version 1 string to two lines would change the record form that CL1 is planned to change.

*   [3] nit, `crates/gateway/src/main.rs` line 1479: fix. Confirmed: the line "The response of a `fix_plan` that found no finding for the argument." sits at line 1479, above the doc of `gate_stopped_response` (line 1482), and `fn not_a_finding` has no doc. Trivial: move that one line above `fn not_a_finding`. Diff review round 1 raised the same point as P3 (`followups.md`).

*   [4] nit, `docs/agents.md` line 614: fix. Confirmed: line 614 gives `"lines":[]` for a gate stop, while `gate_stopped_response` answers with one line (the unit test `fix_plan_on_a_previous_helper_is_refused_with_helper_too_old` asserts it), and the new paragraph below says so. Trivial: say that `lines` holds the gate's one line when the gate stops the target. Diff review round 1 raised the same point as P3 (`followups.md`).

*   [5] nit, `range/up.sh` line 342: fix. Confirmed: `target/helper/seawall-helper-x86_64` built at this head is 569 KiB, not "a few MiB". The same claim is at `range/README.md` line 189. Trivial: drop the size claim, or give the real reason, in both places. Diff review round 1 raised the same point as P3 (`followups.md`).

*   [6] nit, `helper/install.md` line 44: fix. Confirmed: lines 44 and 45 are separate commands, so a pasted block runs `install` after `sha256sum -c` fails. Trivial: join them with `&&`.

*   [7] nit, `helper/install.md` line 50: fix. Confirmed: "Replace a shell helper" (line 50) follows the install block (lines 42 to 46), but it tells the operator what to check before the binary replaces the shell helper. Trivial: move the section, or a one-line pointer to it, above the install block.

To fix: [3], [4], [5], [6], [7]. Contested: [1], [2], both `nit`, recorded here alone (rule 17). No `important` finding is contested.

## Fixes

Fixed: [3], [4], [5], [6], [7], in the commit "fix: code-review findings of TEST-2362". See "## Code-review fixes" in `egm_lite_checklist.md`.

Blocking issues: none
