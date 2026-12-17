# Diff review: TEST-2329

## Round 1

Reviewed head: 1d575fea47f498fa190baa1468fc6876d664a880

[✅ LGTM]

[P2] .claude/skills/task/SKILL.md:274 (section 9, "When the merge holds"): the line still says to "start the batch rebase of section 8, step 6" after every merge that holds. The new paragraph in section 8 (lines 223-225) and AGENTS.md rule 6 say that with GitHub's merge queue on, step 6 applies only to a task that the queue dropped or that `scripts/merge.sh` refused. A coordinator who follows section 9 on the queue path rebases every ready task anyway, which is the work this change meant to remove. Fix: add "unless GitHub's merge queue is on (section 8)" to that line, as rule 8's last paragraph in AGENTS.md now does.

[P2] AGENTS.md:51 and the top comment of .github/workflows/ci.yml: both still say that `scripts/merge.sh` "does not wait for" the `check` job of `ci.yml`. On the queue path, `scripts/merge.sh` now reads that job's `merge_group` run on the merge commit to accept a merged tree that differs from the checked tree (scripts/merge.sh, `queue_check_run`). That is still not waiting for it, but a reader who takes the sentence to mean "merge.sh never looks at ci.yml" gets it wrong. Fix: add a clause such as "it reads only the job's `merge_group` run on the merge commit, on the path of GitHub's merge queue (rule 8)".

[P3] .claude/skills/task/SKILL.md:257-261: the manual confirmation filters the check runs on `conclusion == "success"` only. `scripts/merge.sh` also requires `app.slug == "github-actions"`, `status == "completed"` and `head_sha` equal to the merge commit. The second command, which compares the workflow run's event, path and head sha, covers most of this, but a non-Actions check named `check` would make the first command print a details_url that is not an Actions run. Fix: use the same `select` filter as `queue_check_run`.

### Triage

*   [P2] SKILL.md section 9 still starts the batch rebase after every merge: PROPOSE FIX, deferred to followups.md. The round passed, and a fix now would change a file outside the records folder after the reviewed head (rule 5).
*   [P2] AGENTS.md line 51 and the top comment of ci.yml say merge.sh does not wait for the `check` job: PROPOSE FIX, deferred to followups.md for the same reason.
*   [P3] SKILL.md manual confirmation filters check runs on `conclusion` only: PROPOSE FIX, deferred to followups.md for the same reason.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: b56b09e64d83c0d26d72ca02ed64d7e3fd17943a

[✅ LGTM]

The fix-diff (git diff 1d575fea47f498fa190baa1468fc6876d664a880, reviewed head b56b09e64d83c0d26d72ca02ed64d7e3fd17943a) changes three files outside the records folder: .claude/skills/task/SKILL.md, .github/workflows/ci.yml and AGENTS.md. All four fixes match the code they describe:

*   Finding 1: .claude/skills/task/SKILL.md section 9 now reads the queue state with a `gh api graphql` query. The query text is the same as `pr_query` in scripts/merge.sh (line 586), so the confirmation reads the same fields (`state`, `isInMergeQueue`, `autoMergeRequest`, `mergeCommit`) as the wait loop.
*   Finding 4: the line in section 9 that starts the batch rebase now has the clause "unless GitHub's merge queue is on (section 8)". That agrees with section 8 (line 223) and with rule 8 in AGENTS.md.
*   Finding 5: AGENTS.md (the ci.yml paragraph) and the top comment of .github/workflows/ci.yml now say that on the queue path, scripts/merge.sh reads the job's `merge_group` run on the merge commit, and that renaming the file or the job breaks that check. This is correct: `queue_check_run` in scripts/merge.sh compares against the literal `merge_group .github/workflows/ci.yml <sha>` and filters on the name `check`.
*   Finding 6: the `select` filter of the manual confirmation in SKILL.md is now the same as the one in `queue_check_run` (scripts/merge.sh lines 656-657), with the placeholder in place of `$mc`.

`scripts/check_docs.py` passes on the worktree (62 files, 0 problems). No dependency was added or updated.

[P3] .claude/skills/task/SKILL.md:257: the manual check-runs call has no `per_page=100`, but `queue_check_run` in scripts/merge.sh uses it. A merge commit with more than 30 check runs named `check` is unlikely, but adding `&per_page=100` would make the two commands match exactly.

### Triage

*   [P3] .claude/skills/task/SKILL.md:257, the manual check-runs call has no `per_page=100`: PROPOSE FIX, deferred to followups.md. The round passed, and a fix now would change a file outside the records folder after the reviewed head (rule 5).

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: c19cf27ffa8c4b95f23df136c71fe85616eefe9f

[✅ LGTM]

Clean claim checked. Running the same `git range-diff --creation-factor=100 3900be8b788faa20978cae9ac949db6db3b5fb45..d9733bdc67feeed7f725502a5253f9428c946544 39735502b2271fca1f1a506c6c9f6753ae25527c..c19cf27ffa8c4b95f23df136c71fe85616eefe9f` in the worktree gives the same output as the round's range-diff file (apart from the trailing newline). All 8 task commits pair as `=`, with no unpaired commit and no changed line, file header or hunk.

- New head c19cf27ffa8c4b95f23df136c71fe85616eefe9f equals the reviewed head and the worktree `HEAD`.
- New base 39735502b2271fca1f1a506c6c9f6753ae25527c is the merge base of the new head and `origin/main` and equals `origin/main`. Old base 3900be8b788faa20978cae9ac949db6db3b5fb45 is the merge base of the old head.
- The last reviewed head b56b09e64d83c0d26d72ca02ed64d7e3fd17943a is an ancestor of the old head d9733bdc67feeed7f725502a5253f9428c946544. `git diff --name-only` between them lists only files in `docs/tasks/test-2329/` (code-review.md, diff-review.md, egm_lite_checklist.md, followups.md), so the old head holds no unreviewed code.

No findings.

### Triage

None: the round has no findings.

Final verdict: LGTM
