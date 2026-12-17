# Follow-ups: TEST-2326

These P2 and P3 findings were left open by the reviews of the task.

## Diff review round 1

1.  [P3] `.dagger/modules/seawall-checks/main.dang`, `shellcheckScript`: with an empty file list, the script prints one empty `shellcheck-file: ` line and runs `shellcheck` with no arguments, which fails. Guard the call with `if [ "$#" -gt 0 ]`, as `scripts/check.sh` does.
2.  [P3] `docs/dagger-pilot.md`, "Times" table: the Dagger warm cells are cached results with no check run, while the local warm cells run every step. Mark the Dagger warm cells "(cached result)" in the table.
3.  [P3] `docs/dagger-pilot.md`, "Times" table, row 2: the fetch of cold run 1 took 11.4 s against 1.7 to 2.1 s in the other local cold runs, with no note on why. Add one line with the cause, or say it is unexplained noise.

## Diff review round 2 (fix-diff)

1.  [P3] `docs/dagger-pilot.md`, "sccache hit rates": the setup 4 edit rows do not say whether they come from the first module or from the edit runs after the code-review fix. Add one sentence naming which runs the setup 4 statistics come from.
2.  [P3] `docs/dagger-pilot.md`, Recommendation bullet: it compares the 2.9-second Dagger edit figure with the 2.9-second local figure as equal, but the Dagger rerun was taken under a higher load (about 8 against 5.6 to 6.0). Add "under a higher load" or a pointer to the bullet below the "Times" table.

## Diff review round 3 (rebase)

1.  [P2] `docs/dagger-pilot.md`, the edit setup: it calls `crates/evidence` "the only crate of the workspace", but `main` now also has `crates/gateway`. Say "the only crate of the workspace when the pilot ran".
2.  [P2] `docs/dagger-pilot.md`, the list of steps that the module does not port: `main` added a `helper-tests` step to `scripts/check.sh` (`helper/tests/refused_input.sh`), which the module does not port either. Name the step, or say that the list and the times are from the `scripts/check.sh` of the measured base.

## Code review

1.  [nit] `.dagger/modules/seawall-checks/main.dang`, `repo`: in a task worktree `.git` is a file that points outside the upload, so `git ls-files` fails in the container and the `docs` and `shellcheck` checks fail. Fail early with a clear message when `.git` is not a directory, or name the limit in the module's doc string.
2.  [nit] `.dagger/modules/seawall-checks/main.dang`, `shellcheckFiles` and `shellcheckScript`: two copies of the shellcheck pathspecs, so the file-list test does not check the list that the check uses. Build the list once and use it in both places.
3.  [nit] `docs/dagger-pilot.md`, "Times": the 1a warm median (107.1 s) is about 38 s more than the 1b warm median (2.5 s) and the unported steps (66.9 s) together. Time each step of 1a, or say where the rest goes.
4.  [nit] `docs/tasks/test-2326/egm_lite_checklist.md`, "Change targets": the module target still names `dagger.json` and "`engineVersion` in `dagger.json`". Dagger 1.0 uses `dagger.toml` and `dagger-module.toml`, as the "Build notes" say.

Follow-up 1 of diff review round 1 (`shellcheckScript` with an empty file list) was marked to fix by the code review and is fixed in the code-review fixes (see the checklist).
