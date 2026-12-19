# Code review: TEST-2380

The built-in `code-review` skill ran as `code-review medium 59`, on pull request #59 and its head `a4144fc81915d8d7048f23fdc683c97dad86e630`. It ran forked in the background and returned the review below as its result. The output holds no local absolute path, so nothing in it is replaced.

```json
[
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 283,
    "summary": "Reviewers can be handed a shortened diff with nothing to show it was cut. In `diffInstruction` and in rebase step 4 (line 550), the PR replaces `rtk bypass git diff` and `rtk bypass git range-diff` with plain `git diff`/`git range-diff` into a file. It also drops the AGENTS.md line 319 reason that \"the command-output filter shortens diffs\". This holds only if rtk is gone from every machine and session that runs the runner, yet this session's global instructions still load RTK.md ('Command output here is condensed'). Where its rewrite hook is still active, plain `git diff <base> > FILE` becomes a filtered command, so the file holds a condensed diff. Fix: make sure rtk and its hook are gone everywhere the runner runs, or add a check that the diff file is whole (its `diff --git` headers match `git diff --name-only <base>`) instead of leaving that check for a later run.",
    "failure_scenario": "A builder runs on a machine where the rtk hook is still installed and writes `git diff <base> > diff-1.diff`. The hook rewrites the command to `rtk git diff`, so the file holds condensed hunks. The reviewer passes with LGTM on code it never saw, and merge.sh accepts the round. This is the same failure the deleted AGENTS.md lesson was written to prevent.",
    "severity": "important"
  },
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 103,
    "summary": "A builder can still read part of a file and then write it back. The new BUILDER line, and the copy in SKILL.md manual-flow step 1, calls 'cat or the Read tool' the way to read a whole file. Neither is whole for a large file: the Read tool stops at its default line and size limits, and shell output from `cat` gets its middle cut. A builder that obeys the rule can still rewrite a file from a partial read, which is the checklist overwrite seen in test-2330. Fix: name a check of completeness (e.g. compare `wc -l` with the lines read, or read with an offset and limit until the end) and prefer exact-string edits over writing back a whole file.",
    "failure_scenario": "A builder reads a 2500-line file with the Read tool and gets 2000 lines. It believes it has the whole file under the new rule and writes the file back. The last 500 lines are silently dropped.",
    "severity": "important"
  }
]
```

## Findings the skill left out of its result

The skill's own run listed three more findings, which its result left out because they are `nit` or `pre_existing`. They are copied here verbatim from that run, so that each one gets its triage.

```json
[
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 550,
    "summary": "Colored range-diff output can make the runner's clean-rebase check give the wrong answer. Rebase step 4 runs `git range-diff` without `--no-color`, while scripts/rebase-clean.sh line 169 and scripts/merge.sh line 474 both pass `--no-color` for the same check. The PR rewrote this line and left the flag out. Under `color.ui=always` or `color.diff=always`, the file written by `>` holds ANSI escapes, so the PAIR_LINE and CHANGED_LINE patterns no longer match. Fix: write `git range-diff --no-color --creation-factor=100 ...`, and use `git diff --no-color` in `diffInstruction` too.",
    "failure_scenario": "A machine has `color.diff=always`. The range-diff file then starts its lines with escape codes, the builder's pattern check does not match the changed-line markers, and it calls a rebase with changed commits clean. The reviewer then checks a file full of escape codes.",
    "severity": "pre_existing"
  },
  {
    "file": "AGENTS.md",
    "line": 319,
    "summary": "The lesson no longer says why diffs go to reviewers as files. It now reads only 'A reviewer reads the whole diff from the file.' The removed sentence named the real risk: command output gets shortened. That risk remains with any output filter, and with the shell tool's own cut of long output to the middle. Fix: keep the reason in a form that names no tool, e.g. 'Command output can be shortened; a review of a shortened diff misses code.'",
    "failure_scenario": "A later editor reads the lesson as optional and passes a diff inline or through tool output. The tool cuts the middle of a long diff, and the reviewer misses code with no sign that anything is gone.",
    "severity": "nit"
  },
  {
    "file": ".claude/workflows/task-runner.js",
    "line": 103,
    "summary": "The builder gets two read rules that seem to conflict. 'Read a whole file with cat or the Read tool.' comes right after 'Read sections of large files by grep.' The diff review raised this as a P3, but it went to followups.md unfixed, so the PR ships the confusing text in every builder brief. Fix: use the wording the reviewer proposed ('When you need a whole file, read it with cat or the Read tool. ...') before merge, with the fix-diff round.",
    "failure_scenario": "A builder takes the first sentence as a general order and reads large files whole, which uses up its context. Or it takes the grep line as the rule and then writes back a file it read only in sections.",
    "severity": "nit"
  }
]
```

## Triage

The findings are numbered [1] to [5] in the order above. Each was checked against the pull request head `a4144fc81915d8d7048f23fdc683c97dad86e630`.

*   [1] important, `.claude/workflows/task-runner.js` line 283 (and rebase step 4, line 550), a shortened diff through an rtk rewrite hook: contest. The failure needs an rtk binary and a hook that rewrites `git diff` into `rtk git diff`. On the machine that runs the runner neither exists: `command -v rtk` finds nothing, and no hook in the user, project or worktree `settings.json` calls rtk (the hooks are codegraph, impeccable, the Orca agent hooks and `.claude/hooks/guard-bash.sh`, and `git grep -n -i rtk -- . ':!docs/tasks'` finds nothing). The user's global `CLAUDE.md` no longer names `RTK.md` (`grep -c -i rtk` prints 0). The text the finding quotes is from the reviewing session's start, which loaded it before the owner removed rtk. Without an rtk binary, a leftover hook would make `git diff` fail with "command not found" and leave an empty file, which the builder sees. It cannot produce a condensed diff. The owner's settings outside the repository are a pre-review exclusion of the checklist, and the checklist's "Deferred empirical tests" already check that the next runner run's diff files are whole. A standing completeness check of each diff file is a new feature, not part of removing rtk, so it goes to `followups.md`.

    Accepted by: coordinator

*   [2] important, `.claude/workflows/task-runner.js` line 103 (and `.claude/skills/task/SKILL.md` line 195), "cat or the Read tool" is not a guarantee of a whole read: fix. The finding holds: the Read tool reads a set number of lines by default, and the shell tool can cut the middle of a long output, so a builder that follows the line can still write back a file it read in part. Fix: reword the `BUILDER` line, folding in the wording of [5] and of the P3 of diff review round 1, to "When you need a whole file, read it with cat or the Read tool, and check that you got all of it: the line count matches `wc -l`, or read on with an offset until the end. Prefer exact-string edits to writing back a whole file. Never write back a file that you read only in part, such as a section found by grep." Shorten the SKILL.md brief entry to match. The fix gets the one fix-diff round (rule 16).

    Fix: 57d67942c56227c9268f2bd52a4c265690a1778b.
*   [3] pre_existing, `.claude/workflows/task-runner.js` line 550, `git range-diff` without `--no-color`: follow-up. Confirmed: `scripts/rebase-clean.sh` line 169 passes `--no-color`, and the runner's rebase step 4 does not, before and after this change. This change only removed `rtk bypass` from the line. The fix changes the runner's diff commands beyond this task, so it goes to `followups.md`.
*   [4] nit, `AGENTS.md` line 319, the lesson lost its reason: follow-up. Confirmed: the line now says only that a reviewer reads the whole diff from the file. A reason that names no tool is a wording improvement that needs no fix-diff round of its own, but it is not trivial enough to change outside the review, so it goes to `followups.md`.
*   [5] nit, `.claude/workflows/task-runner.js` line 103, the two read rules seem to conflict: fixed with [2]. It repeats the P3 of diff review round 1, already in `followups.md`. The wording of the fix for [2] takes it in.

To fix: [2]. Contested: [1].

Blocking issues: none
