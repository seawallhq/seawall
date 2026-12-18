# Follow-ups: TEST-2341

*   [P2] From diff review round 1: the two `[⚠️ UNVERIFIED]` items of the checklist (the `ovmf` file names and `/dev/kvm` on the `ubuntu-26.04` runner), "## CI run" and the package versions in docs/dependencies.md wait for the first `integration` run. Fix: after the run, fill "## CI run" and the versions, clear both tags, and run a new diff-review round when the firmware paths or the workflow change.
*   [P3] From diff review round 1: README.md line 47, "It runs in CI on each change that touches more than the documentation", is wider than the light paths of scripts/check-integration.sh, which also count a change under `.claude/` as light. Fix: "on each change outside the light paths of AGENTS.md, "The integration check"", or name `.claude/` next to the documentation.
*   [P3] From diff review round 2: the header comment of scripts/tests/test_check_integration.sh line 7 runs to about 130 columns, while the lines around it wrap near 100. Fix: rewrap it.
*   [P3] From diff review round 3 (rebase): the task is not done until "## CI run" of the checklist is filled in and the two `[⚠️ UNVERIFIED]` tags are resolved. Fix: the P2 entry from round 1.
