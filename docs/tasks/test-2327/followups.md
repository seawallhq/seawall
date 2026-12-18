# Follow-ups: TEST-2327

## From diff review round 1

*   [P2] `helper/seawall-helper` (`ctvmap`, `hfield`, the `walk` family test and the `fact_package_version` awk): only manual container runs recorded in the checklist cover the new parser and state logic. Fix: add a shell test under `helper/tests/` that runs the helper with stub `ss`, `nft` and `dpkg-query` on a temporary `PATH`, using the cases of the checklist section "Fact commands for docs/m0-answers.md", and run it from `scripts/check.sh` step 9.
*   [P3] `helper/seawall-helper` (`perform_firewall`): the step does not read `listening` before it runs, so a port that another ruleset already shows as `blocked` or `restricted` passes the check after the step even when the step's own table has no effect. The gap predates this task. Fix: record the `listening` value before the step and require a change from `allowed`, or state the limit in the design section "The helper".

## From code review

*   [pre_existing] `helper/seawall-helper` (`perform_firewall`): `not-listening` and `local-only` read after the firewall step leave `why` empty, so the step passes and the table stays. The checklist item for `perform_firewall` says they restore the table. Fix: add a `*)` branch that sets `why`, or correct the checklist and the design if accepting them is intended.
