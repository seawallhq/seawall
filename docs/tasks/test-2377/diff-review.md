# Diff review: test-2377

## Round 1

Reviewed head: 01a866f7f8c0548c234ac27c3f812da06dc555e5

[P1] docs/tasks/test-2377/egm_lite_checklist.md lines 24-38: the checklist was written back after a partial edit and is now corrupted, the failure that the safe-read rule of this task is meant to stop. The current "## Handoff" body (Step done: exec ... / Head / Next: scripts/check.sh, then diff review round 1 / Read) and the whole "## Writing audit" section were spliced into the middle of the "Checklist." bullet of "### Where each record lives". That bullet now reads "Same content as today: header, `Spec review:` line, `## Handoff", then the handoff lines, then "## Writing audit", and then a stray heading line "## Known risks`, `## Writing audit`, `## Code-review fixes`, legend." (git grep '^## ' shows it as a level-2 heading). The real "## Handoff" section at the end of the file (around line 148) is stale: it still says "Step done: triage of spec review round 2 ... Next: exec". Every builder step reads "## Handoff" first, so the next step (this round's triage) is told that exec comes next. The writing audit record of rule 18 also sits under "## Decisions" instead of in a section of its own. The splice came in with commit 46b0c96 and is still there at the reviewed head. Fix: restore the "Checklist." bullet to its text from e85f9cf ("... header, `Spec review:` line, `## Handoff`, `## Known risks`, `## Writing audit`, `## Code-review fixes`, legend."). Put the current handoff lines in place of the stale body of the "## Handoff" section under the "Spec review: required" line. Move "## Writing audit" to its own section, for example after "## Pre-review exclusions" and before the "---" rule. Read the whole file with cat before you write it back.

[P3] scripts/check_docs.py last line: the change removes the newline at the end of the file ("\ No newline at end of file" after sys.exit(main(sys.argv[1:]))). Fix: add the newline back.

[P3] .claude/workflows/task-runner.js, rebaseCleanStep item 3: the brief now says the script "runs scripts/check.sh and outlives the 10-minute limit". scripts/rebase-clean.sh still pushes through the pre-push hook, so check.sh runs twice, and SKILL.md section 5 still says "twice". Fix: keep "twice (its own run and the pre-push hook)" in the runner brief.

[P3] scripts/rebase-clean.sh, the round number: done_rounds counts every comment whose body starts with "## Diff review round ", whatever its author. scripts/merge.sh counts only record comments by a user with write, maintain or admin. So a passer-by's fake round comment moves the number that --round must match, and the runner escalates with "ERROR round". It never weakens a merge check. Fix: count only comments whose user.type is "User", or say in the header comment that a foreign round comment makes --round mismatch.

[P3] scripts/merge.sh block_value and the "Spec review:" count: they grep the whole pull request body, not only the "## Records" section. A summary paragraph that quotes a line such as "Last reviewed head: <sha>" on a line of its own makes the count 2 and refuses the merge. That is safe, but the refusal text points to the "## Records" block. Fix: limit the grep to the "## Records" section, or name "the PR body" in the refusal text.

### Triage

*   [P1] Checklist corrupted by a partial write-back: PROPOSE FIX, applied. The "Checklist." bullet of "Where each record lives" has its text from e85f9cf again, the current handoff replaces the stale body of "## Handoff", and "## Writing audit" is its own section after "## Pre-review exclusions". The file was read whole before the write.
*   [P3] scripts/check_docs.py lost its final newline: PROPOSE FIX, applied. The newline is back.
*   [P3] Runner rebase-clean brief drops "twice": PROPOSE FIX, applied. Item 3 of the brief says the script runs scripts/check.sh twice (its own run and the pre-push hook), as SKILL.md section 5 does.
*   [P3] scripts/rebase-clean.sh counts round comments of any author: PROPOSE FIX, applied. The count keeps only comments whose user.type is "User", the header comment says that a foreign round comment of a user still moves the number and --round then refuses, and the case "round from the comments, no round folder" of scripts/tests/test_rebase_clean.sh adds a bot's round comment that does not count.
*   [P3] scripts/merge.sh reads the block lines from the whole body: PROPOSE FIX, applied. The refusal text now says "the PR body needs exactly one '<label>:' line, found N, in its '## Records' block or anywhere else in the body", so it points to the whole body. The check stays strict.

Final verdict: findings 1 P1, 4 P3

## Round 2

Reviewed head: 8158eb66a72c7bde8345c58957c1791f3133246b

[✅ LGTM]

[P3] .claude/skills/task/references/diff-review-prompt.md lines 53-57 and spec-review-prompt.md lines 45-49: the new paragraph says "A contested P0 or P1 without an "Accepted by:" line may be raised again." and then "Recorded contested findings are not raised again." The second sentence is right only if the reader knows that AGENTS.md rule 17 counts a contested P0 or P1 as "recorded" only when it has an Accepted by: line. Read alone, it can tell a reviewer to drop a contested P1 that has no acceptance. Fix: delete the sentence, or write "A contested finding counts as recorded only as the sentences above say (AGENTS.md rule 17)."

[P3] .claude/skills/task/SKILL.md line 209 (section 7): the text says that the runner writes the output to `code-review.md` in the round folder. The runner writes `code-review.comment.md`, `code-review-continued.comment.md` and `followups-code-review.md` (.claude/workflows/task-runner.js, CR_COMMENT, CR_CONTINUED, crFollowups). A coordinator who reads the round folder after an escalation looks for a file that does not exist. Fix: name the runner's file names in section 7. Section 7's manual steps (line 220) can keep `code-review.md`.

[P3] .claude/skills/task/SKILL.md line 200 (manual flow, item 2): the list of values for a reviewer names the worktree, the task requirements, the checklist path and the diff file. Both reviewer prompts now also have an `<earlier rounds>` part, and the runner fills it in (the record comments of the pull request, or the *.comment.md files of the round folder). Fix: add "the earlier rounds: the record comments of the pull request, or the comment files in the round folder before it exists" to that list.

[P3] .claude/workflows/task-runner.js reviewRound, postText (around line 402): once the pull request exists, the triage of a fix-diff round or of a reviewer's (rebase) round posts the round comment and sets "Last reviewed head:" to a head that is not pushed yet. The push comes later, in the publish step. In the rebase phase of a normal run, the pull request is already ready, so this body edit starts a records run that fails ("last reviewed head ... is not the PR head") until publish pushes. A run that escalates between the two steps leaves a round comment that names a commit GitHub does not have. scripts/rebase-clean.sh avoids this on purpose ("the push comes before the comment"). Fix: in the triage, when the pull request exists, push with --force-with-lease before posting, or have the publish step post the comment and update the block after its push. At the least, say in the runner's header comment that a records run is expected to fail for a short time here.

[P3] AGENTS.md line 298 (rule 18): the exclusion list no longer names `docs/tasks/`. `docs/tasks/test-2377/` stays in the tree, and this change edits it. So under the new rule its checklist and review records are user-facing documents that need a writing audit, and the checklist's "## Writing audit" does not list them. scripts/check_docs.py still excludes that folder. Fix: add "and `docs/tasks/test-2377/` until the next task deletes it" to the rule 18 exclusion, as AGENTS.md step 7 already says for check_docs.py.

### Triage

*   [P3] Reviewer prompts: "Recorded contested findings are not raised again." reads as dropping a contested P1 with no "Accepted by:" line: PROPOSE FIX, deferred to followups.md. The round passed, and a change after the reviewed head needs a new round (AGENTS.md rule 5).
*   [P3] SKILL.md section 7 names `code-review.md` in the round folder, where the runner writes `code-review.comment.md`, `code-review-continued.comment.md` and `followups-code-review.md`: PROPOSE FIX, deferred to followups.md.
*   [P3] SKILL.md manual flow item 2 leaves out the `<earlier rounds>` value of the reviewer prompts: PROPOSE FIX, deferred to followups.md.
*   [P3] Runner triage posts the round comment and sets "Last reviewed head:" before the publish step pushes that head: PROPOSE FIX, deferred to followups.md.
*   [P3] AGENTS.md rule 18 no longer excludes `docs/tasks/test-2377/`, which stays in the tree until the next task: PROPOSE FIX, deferred to followups.md.

Final verdict: LGTM

## Round 3 (fix-diff)

Reviewed head: 0bc5a5ed12035ab6e3bbf1f8d88125fcced3d31c

[✅ LGTM]

The fix-diff changes one sentence of .claude/skills/task/SKILL.md (line 354, "When to ask the user"): contesting a P0 or P1 now gives its entry in a `## Coordinator decisions` comment the line `Accepted by: coordinator`, instead of a checklist entry. This matches AGENTS.md line 109, rule 15 (line 274, 278), rule 17 (line 289), SKILL.md lines 179, 201, 225 and 356, and the checklist's "Coordinator decisions and contested findings" item. No other place in SKILL.md, AGENTS.md, the runner or the reviewer prompts still tells the coordinator to write `Accepted by: coordinator` into the checklist.

The rest of the diff is records in docs/tasks/test-2377/ (code-review.md, the round 2 entry of diff-review.md, the checklist's "## Code-review fixes" and "## Handoff", and followups.md). They are consistent with each other: code-review finding [1] is fixed and marked [x] in the checklist, findings [2] and [3] are follow-ups (finding [2] is already in followups.md from diff round 2, finding [3] is added), and the five P3 findings of diff round 2 are each in followups.md. The handoff names the last reviewed head 8158eb66a72c7bde8345c58957c1791f3133246b, which is the baseline of this round. The records hold no local absolute path.

[P3] .claude/skills/task/SKILL.md line 354: "which gives its entry in a `## Coordinator decisions` comment the line `Accepted by: coordinator`" is hard to parse (two objects after "gives"). Fix: "You can decide it by contesting it, with an entry that has the line `Accepted by: coordinator` in a `## Coordinator decisions` comment, or by approving a fix."

### Triage

*   [P3] SKILL.md "When to ask the user": the sentence "which gives its entry in a `## Coordinator decisions` comment the line `Accepted by: coordinator`" is hard to parse: PROPOSE FIX, deferred to followups.md. The round passed, and a change after the reviewed head needs a new round (AGENTS.md rule 5).

Final verdict: LGTM
