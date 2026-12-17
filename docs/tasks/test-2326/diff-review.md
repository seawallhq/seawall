# Diff review: TEST-2326

## Round 1

Reviewed head: 9b1da27159a847df0f5a010267c51299de0c3ae1

[✅ LGTM]

Checked at head 9b1da27159a847df0f5a010267c51299de0c3ae1 against the merge base 082b878d92f4730432f0af18a188c449019b3939:

*   Gate unchanged: `git diff 082b878 -- scripts/check.sh scripts/merge.sh scripts/rebase-clean.sh .githooks scripts/lib .github` is empty. No hook, script or workflow calls the module, and `docs/dagger-pilot.md` says so.
*   The module's checks run the same commands as `scripts/check.sh`, and the shellcheck file list uses the same `git ls-files` pathspecs.
*   Rule 20: cargo-deny 0.22.3, ShellCheck v0.12.0 and sccache v0.21.0 are the newest GitHub releases. Python 3.15.3 is the newest CPython tag. The digests of `rust:1.100.1-slim-trixie` and `python:3.15.3-slim-trixie` match Docker Hub. Dang SDK v1.0.1 is its newest tag. Dagger v1.0.0-beta.32 is the owner exception recorded in the checklist and next to the pin in the comparison.
*   The acceptance criteria are met: cold, warm and one-crate-edit times for the four setups against `scripts/check.sh`, the answer on rerunning one check with what it needs, and a recommendation (adopt in part) with the reasons and the smallest next task. The summary figures in "Recommendation" (39 to 61 s Dagger cold, 7.3 to 7.4 s local cold, 8.6 to 11.0 s Dagger edit, 76 to 122 s for `scripts/check.sh`) agree with the table.
*   Spot check of the sources: dagger.io/pricing lists no free plan, and its cheapest plan is 20 dollars a month, as the comparison says.
*   `scripts/check_docs.py`: 34 files, 0 problems.

[P3] `.dagger/modules/seawall-checks/main.dang`, `shellcheckScript` (lines 183-193 of the file): with an empty file list, the script prints one empty `shellcheck-file: ` line and runs `shellcheck` with no arguments, which fails. `scripts/check.sh` (lines 87-89) skips the call when the list is empty. The repository has shell files today, so the pilot is not affected. Fix: guard the call with `if [ "$#" -gt 0 ]`, as `scripts/check.sh` does.

[P3] `docs/dagger-pilot.md`, "Times" table: the Dagger warm cells (1.1 to 1.6 s) are cached results with no check run, while the local warm cells run every step. A bullet below the table says so, but a reader of the table alone compares unlike runs. Fix: mark the Dagger warm cells "(cached result)" in the table.

[P3] `docs/dagger-pilot.md`, "Times" table, row 2: the fetch of cold run 1 took 11.4 s against 1.7 to 2.1 s in every other local cold run, with no note on why. Fix: add one line saying the cause (network, for example) or that it is unexplained noise.

### Triage

All three findings are [P3]. The round passed, so this round changes nothing outside the records folder (rule 5). Each one goes to `followups.md`.

1.  [P3] `shellcheckScript` with an empty file list: PROPOSE FIX, deferred to `followups.md`. The fix is right, but it changes the module after the reviewed head.
2.  [P3] Dagger warm cells in the "Times" table: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.
3.  [P3] The 11.4 s fetch of cold run 1: PROPOSE FIX, deferred to `followups.md`. It changes `docs/dagger-pilot.md` after the reviewed head.

Final verdict: LGTM
