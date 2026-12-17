# Code review: TEST-2326

Note: the `code-review` skill was started with `code-review medium 12` and ran forked, so the Skill tool returned no review text. The output below is the forked run's own final reply, copied verbatim from that run's transcript, not a second run. The instructions that the forked run received carry the header "high effort → 4 inline angles (bugs + conventions) → dedup (no verify) → ≤10 findings", although the level passed was medium. The instructions tell the reviewer to run its finder angles itself, with no subagents. The reply holds no local absolute path, so nothing in it was replaced.

Reviewed pull request: #12, head 3c8b1d404771c8a997807f0e35b7b194b45f5c85.

## Output

```json
[
  {
    "file": ".dagger/modules/seawall-checks/main.dang",
    "line": 47,
    "summary": "The `deny` check is not cached the way the docs say: its apt-get step reinstalls git on every crate edit. In `deny`, `.withExec([\"sh\", \"-c\", aptGit])` runs on `rust`, which already has `/src` from `rustSource` (and the cache mounts in VOLUMES mode). Any source change invalidates the step, so each edit run does `apt-get update` and installs git over the network again. The pilot blames deny's 7.4 to 10.0 s edit time on the advisory database fetch, and this throws off the Dagger edit figures behind the recommendation. Fix: install git in `rustToolchain` before `withDirectory` (or in a separate base container), then re-measure the edit rows or note the apt cost.",
    "failure_scenario": "One-crate edit to crates/evidence/src/lib.rs → rustSource digest changes → the deny pipeline reruns apt-get update and installs git before cargo deny → the edit-run time for deny and for the whole Dagger run is inflated, while docs/dagger-pilot.md says git is added 'in a cached step' and puts the time down to the advisory DB",
    "severity": "important"
  },
  {
    "file": "docs/dagger-pilot.md",
    "line": 49,
    "summary": "This bullet tells readers that git is installed in a cached step and that deny's edit-run cost comes from the advisory-database clone. Neither is true while the apt step sits after the source mount (see the previous finding). The 'Dagger makes the loop slower' case rests partly on these edit times. Fix: once the module is fixed, re-measure the 3a/3b/4 edit rows, or say that part of the deny time is the apt reinstall.",
    "failure_scenario": "The owner reads that Dagger edit runs cost 8.6–11.0 s mostly because of cargo deny's advisory fetch, and decides on that basis, but part of the cost comes from the module's own uncached apt step",
    "severity": "important"
  },
  {
    "file": ".dagger/modules/seawall-checks/main.dang",
    "line": 93,
    "summary": "`dagger check` fails `docs` and `shellcheck` in a normal task worktree. `repo` uploads the workspace and relies on `.git` being a directory, but in a worktree (where AGENTS.md has all work happen) `.git` is a gitlink file that points outside the upload. `git ls-files` then fails in the container. The pilot only worked because every run used a fresh non-worktree clone. Fix: fail early with a clear message when `.git` is not a directory, or pass the file list or a git source into the module. Also state the limitation where the module is introduced.",
    "failure_scenario": "A developer runs `dagger check` from a task worktree → in the container, `git ls-files` exits 128 ('not a git repository') → `docs` and `shellcheck` fail with a git error unrelated to the code",
    "severity": "nit"
  },
  {
    "file": ".dagger/modules/seawall-checks/main.dang",
    "line": 183,
    "summary": "When there are no shell files, `shellcheckScript` prints an empty `shellcheck-file: ` line and runs `shellcheck` with no arguments, which fails. scripts/check.sh skips the call when its list is empty. The behaviour differs from the gate it claims to mirror. Fix: wrap the printf and shellcheck calls in `if [ \"$#\" -gt 0 ]; then ...; fi`.",
    "failure_scenario": "Workspace with no *.sh, .githooks/* or helper/seawall-helper files → `set --` leaves $@ empty → `shellcheck` with no files exits non-zero → the Dagger `shellcheck` check fails while scripts/check.sh passes",
    "severity": "nit"
  },
  {
    "file": ".dagger/modules/seawall-checks/main.dang",
    "line": 75,
    "summary": "The file-list test does not check the list that the `shellcheck` check actually uses. `shellcheckFiles` runs `shellcheckList`, but `shellcheck` builds its own list in `shellcheckScript` with a second copy of the pathspecs. The empty diff the pilot reports therefore proves nothing about the check's input. Fix: build one list and use it in both places, for example by having shellcheckScript read the output of shellcheckList, or compare the `shellcheck-file:` lines that the check itself prints.",
    "failure_scenario": "Someone edits the pathspec in shellcheckScript and not in shellcheckList (or the other way round) → `shellcheck-files` still matches `git ls-files` → the file-list test passes while the check reads a different set of files",
    "severity": "nit"
  },
  {
    "file": "docs/dagger-pilot.md",
    "line": 38,
    "summary": "The time breakdown does not add up. 1a warm is 107.1 s, 1b warm is 2.5 s, and the unported steps are 66.9 s, which leaves about 38 s that no step accounts for. The Recommendation still says the unported steps 'take 67' of the 76–122 s. Fix: say where the remaining time goes (load noise, the gitleaks history scan, and so on), or time each step of 1a separately so the breakdown adds up.",
    "failure_scenario": "A reader adds 2.5 s (ported) and 66.9 s (unported) to get 69.4 s, compares it with the 107.1 s median for 1a, and cannot tell which part of the loop is slow",
    "severity": "nit"
  },
  {
    "file": "docs/tasks/test-2326/egm_lite_checklist.md",
    "line": 34,
    "summary": "The checklist's change targets still name `dagger.json` (the module location and 'engineVersion in dagger.json'), but the change ships `dagger.toml` and `.dagger/modules/seawall-checks/dagger-module.toml`. A reviewer who checks the rule 20 pin list against this checklist looks in a file that does not exist. Fix: update the target bullets to dagger.toml/dagger-module.toml (the Build notes already mention it).",
    "failure_scenario": "A diff reviewer looks for `engineVersion` in dagger.json, which is not in the diff, and either misses the pin or raises a false finding",
    "severity": "nit"
  }
]
```

## Triage

1.  [important] `.dagger/modules/seawall-checks/main.dang` line 47, `deny` reinstalls git on each crate edit: FIX. Confirmed. In `deny`, `.withExec(["sh", "-c", aptGit])` runs on `rust`, which is `rustToolchain.withDirectory("/src", rustSource)` (line 128). A change to `rustSource` changes the input of that exec, so Dagger reruns `apt-get update` and the git install on every one-crate edit. In `gitBase` (lines 149-156) the apt step comes before `withDirectory`, so only `deny` has the problem. Fix: add the apt step to `rustToolchain`, before the source is mounted, and drop it from `deny`. Then rerun the Dagger edit rows (3a, 3b, 4), or say in the comparison that the old edit rows include the apt step.
2.  [important] `docs/dagger-pilot.md`, the git step and the deny edit time: FIX, with finding 1. The finding names line 49, but the statements are at line 44 ("`cargo deny check` took longest, 7.4 to 10.0 seconds, because an edit to a crate reruns it and it fetches the advisory database") and line 100 ("The module adds `git` in a cached step"). Both are wrong while the apt step follows the source mount. Fix: after the module fix, update the edit times and the Recommendation figures (8.6 to 11.0 s) from the new runs, or state the apt cost next to the old figures.
3.  [nit] `main.dang` line 93, `dagger check` fails `docs` and `shellcheck` in a task worktree: follow-up. The comparison already states the limit in "Method" (line 153), and the checklist does in its `docs` target. Failing early, or naming the limit in the module's doc string, goes to `followups.md`.
4.  [nit] `main.dang` line 183, `shellcheckScript` with an empty file list: FIX. The same defect as follow-up 1 of diff review round 1. The guard `if [ "$#" -gt 0 ]` is trivial and clearly right, and the module changes for finding 1 anyway.
5.  [nit] `main.dang` line 75, `shellcheckFiles` and `shellcheckScript` keep two copies of the pathspecs: follow-up. Today both copies are the same (lines 187 and 196). One shared list needs a change to how the script reads its files, which is not trivial in Dang, where `${files[@]}` does not load (comparison line 99). It goes to `followups.md`.
6.  [nit] `docs/dagger-pilot.md` line 38, the 1a time breakdown does not add up: follow-up. The 1a warm runs spread from 81.6 to 121.7 s under a load average of 5.6 to 6.0 (line 41), so the medians of single steps do not add up to the median of the whole run. Explaining the gap needs per-step times of 1a, which the pilot did not record. It goes to `followups.md`.
7.  [nit] `docs/tasks/test-2326/egm_lite_checklist.md` line 34, the change targets name `dagger.json`: follow-up. The targets record the plan that the spec review checked, and the "Build notes" (line 62) record that Dagger 1.0 uses `dagger.toml` and `dagger-module.toml`. The comparison's pin table names `dagger-module.toml` for `engineVersion`. It goes to `followups.md`.

Marked to fix: findings 1, 2 and 4. Contested: none.

Blocking issues: none
