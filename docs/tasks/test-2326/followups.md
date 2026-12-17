# Follow-ups: TEST-2326

These P2 and P3 findings were left open by the reviews of the task.

## Diff review round 1

1.  [P3] `.dagger/modules/seawall-checks/main.dang`, `shellcheckScript`: with an empty file list, the script prints one empty `shellcheck-file: ` line and runs `shellcheck` with no arguments, which fails. Guard the call with `if [ "$#" -gt 0 ]`, as `scripts/check.sh` does.
2.  [P3] `docs/dagger-pilot.md`, "Times" table: the Dagger warm cells are cached results with no check run, while the local warm cells run every step. Mark the Dagger warm cells "(cached result)" in the table.
3.  [P3] `docs/dagger-pilot.md`, "Times" table, row 2: the fetch of cold run 1 took 11.4 s against 1.7 to 2.1 s in the other local cold runs, with no note on why. Add one line with the cause, or say it is unexplained noise.
