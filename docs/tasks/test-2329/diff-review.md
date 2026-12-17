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
