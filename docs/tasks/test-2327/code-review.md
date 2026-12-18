# Code review: TEST-2327

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #21 at head a27a954ac797b21121618ab0456dc082746500d6, in one agent. The instructions ask for no subagents. The diff came from `gh pr diff 21`, with the full text read from `git diff origin/main...HEAD` because the command-output filter shortens diffs.

```json
[
  {
    "file": "helper/seawall-helper",
    "line": 1184,
    "summary": "`apply firewall_restrict_port` keeps the table and counts the step as done when `listening` reads `not-listening` or `local-only` after the step. The `case $fact_value` in `perform_firewall` has branches only for `''`, the two accepted values and `non-local*`, so those two values leave `why` empty. The checklist of this PR (item for `perform_firewall`) says they \"still restore the table as today\", which the code does not do and did not do before this change. Fix: add a `*)` branch that sets `why`, or correct the checklist sentence if accepting them is intended.",
    "failure_scenario": "The service on the port stops, or rebinds to loopback, between the plan and the apply. `read_fact listening` gives `not-listening`, no branch sets `why`, and `apply` exits 0 with a table that the post-step check never verified.",
    "severity": "pre_existing"
  },
  {
    "file": "helper/install.md",
    "line": 153,
    "summary": "The docs say the firewall check after the step reads `blocked` when the allow list holds no entry of a family that the listener serves, but the helper reads `blocked` only when every served family has no entry. With a dual-stack listener (`*` or `[::]`) and an IPv6-only list, the IPv4 family is `blocked` and the IPv6 family `restricted`, so the fact is `non-local firewall=restricted`. The same sentence is in the design section \"The helper\" (docs/designs/seawall.md line 180) and in the code comment of `perform_firewall` (helper/seawall-helper line 1186). Fix: say \"no entry of any family that the listener serves\" in all three places.",
    "failure_scenario": "An operator reads the install.md row, applies `firewall_restrict_port 22 fd00::1` on an sshd that listens on `[::]`, and expects `non-local firewall=blocked` from `inspect listening 22`. The helper prints `non-local firewall=restricted`, which the docs do not explain for this case.",
    "severity": "nit"
  },
  {
    "file": "helper/seawall-helper",
    "line": 1189,
    "summary": "The post-step check now also accepts `non-local firewall=blocked`, and `perform_firewall` does not read `listening` before the step. A port that another table already drops for every served family reads `blocked` with or without the seawall table, so the check cannot tell whether the step's own table had any effect. Fix: record `listening` before the step and require a change from `allowed`, or state the limit in the design section \"The helper\".",
    "failure_scenario": "Another `inet` table has an input chain with `policy drop` and no accept for port 8080. `apply firewall_restrict_port 8080 fd00::1` adds its table; `listening 8080` reads `blocked` before and after, and the step passes whether or not its table filters anything.",
    "severity": "nit"
  }
]
```

### Triage

1. [pre_existing] `perform_firewall` accepts `not-listening` and `local-only` after the step. The code path is unchanged by this pull request: before it, the `case` had the same `''` and `non-local*` branches only. Not blocking. Written to followups.md, with the wrong checklist sentence.
2. [nit] "no entry of a family" in helper/install.md, docs/designs/seawall.md and the `perform_firewall` comment. Fix: the fix is a wording change in three places and clearly right, since `fam_state` and the fact's combination rule give `blocked` only when every served family is `blocked`. Marked to fix.
3. [nit] `blocked` accepted with no reading before the step. Already recorded in followups.md as the [P3] of diff review round 1. Not blocking, no new entry.

Blocking issues: none
