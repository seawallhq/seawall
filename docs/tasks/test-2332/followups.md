# Follow-ups: TEST-2332

*   [P3] (diff review round 1) `.claude/skills/task/SKILL.md` section 9: move the item for `REFUSE: auto-merge is off` directly under the generic `REFUSE: ...` item, or fold it into that item as its example, so a reader learns that the fix is an owner setting.
*   [P3] (diff review round 1) `scripts/merge.sh` header comment: say that, with GitHub's merge queue, `--dry-run` also refuses when the repository does not allow auto-merge. Fixed in the code-review fixes.
