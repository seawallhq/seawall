# Diff review: TEST-2325

## Round 1

Reviewed head: aff9d610e80524fc4375b59f45f8d1ad698a4e80

[✅ LGTM]

Reviewed head aff9d610e80524fc4375b59f45f8d1ad698a4e80 against the merge base 3dab3c16ce52301c34e0f825c9ffebc016ad9d83. Checked: each of the six questions of "Questions that M0 answers" has a section in docs/m0-answers.md, in the design's order, with the run behind it; the facts match the records of test-2318 ("Fact commands"), test-2319 (313 refused cases, the lock and timer behavior, the step commands as in helper/seawall-helper) and test-2320 (4 vCPUs, 4 GiB, 2.9 GB, 0.95 GB, 1.7 GB, 47 to 78 seconds); the toml and clap "Yes" rows came in with 710fa9f (TEST-2322) and aa13d92 (TEST-2323), as docs/m0-answers.md says. docs/dependencies.md matches Cargo.lock, the crates' Cargo.toml features and users, and the deny.toml skips; crates.io gives the same newest stable versions today (russh 0.66.2, tokio 1.54.2, sha2 0.11.3, serde 1.0.230, serde_json 1.0.157, toml 1.2.3+spec-1.1.0, clap 4.6.10, ssh-key 0.7.0, rand 0.10.5, nix 0.32.0). No Cargo.toml or Cargo.lock change, so rule 20 raises nothing. The table in docs/threat-model.md restates the design's "Threat model" table row for row. The range/scope.toml key rename matches crates/gateway/src/scope.rs and the design's "Scope file", and range/up.sh reads only name, port and host_key, so the rename needs no other change. The drop-in rename in range/provision.sh and range/README.md leaves no other reference to the old name. The range run section shows each part of the M0 pass condition. The writing audit has an entry for each changed user-facing document and each of the three skills. scripts/check_docs.py passes (96 files, 0 problems).

[P2] docs/threat-model.md, "Limits found in M0", last bullet ("Who can read the record then depends on the mode of the record folder, which the install sets."): no install step sets the record folder's mode in M0. `seawall init` (design, "Target Files", the cli `init` bullet) does not create the record folder, packaging is another task, and docs/tasks/test-2325/followups.md leaves open whether packaging sets the folder mode or the writer creates the files 0600. The file mode also comes from the process umask (crates/evidence/src/writer.rs line 136 opens with the default mode), so 0644 is what the run saw under umask 022, not a fixed value. Fix: say that the run saw 0644 under the default umask, that no M0 step sets the folder mode yet, and that the operator keeps the record folder at 0700 owned by `seawall-gw` until the follow-up settles it.

[P3] docs/m0-answers.md, "The smallest machine that runs the tool", first bullet ("after a `scope_check` of the four range targets and three more checks"): the range run made four more requests after the first `scope check`: `--json scope check`, `scope check debian-clean`, `scope check debian-planted` and its `--json` form. The record's 11 lines agree (4 + 4 + 1 + 1 + 1). Fix: "four more checks".

### Triage

*   [P2] docs/threat-model.md, record folder mode: PROPOSE FIX, deferred. The finding holds: no M0 step sets the record folder's mode, and the file mode follows the process umask. The round passed and rule 5 bars a change outside the records folder after the reviewed head, so the fix goes to followups.md, next to the existing record-mode follow-up.
*   [P3] docs/m0-answers.md, "three more checks": PROPOSE FIX, deferred. The record's 11 lines confirm four more checks. The fix goes to followups.md for the same reason.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 5fc7b89cd16eb3b6330d2b54a9508e9d0ad65887

[✅ LGTM]

Fix-diff round of `git diff aff9d610e80524fc4375b59f45f8d1ad698a4e80` at the reviewed head 5fc7b89cd16eb3b6330d2b54a9508e9d0ad65887. The only change outside the records folder is one word in docs/m0-answers.md line 98: "three more checks" became "four more checks". The checklist's "Range run (2026-12-18)" section lists four requests after the first `seawall scope check` (`--json scope check`, `scope check debian-clean`, `scope check debian-planted` and its `--json` form), and the record's 11 lines agree (4 + 4 + 1 + 1 + 1), so the fix is right. The bullet stays under the 22-word limit, and the writing audit has an entry for the fix in each of the three skills. The records changes are consistent: code-review.md holds the skill output and its triage, diff-review.md holds round 1 with its `Reviewed head:` and `Final verdict: LGTM` lines standing alone, followups.md marks the [P3] as fixed and keeps the record-mode [P2], and the checklist's "## Code-review fixes" section matches the triage. No dependency changes, so rule 20 raises nothing. No local absolute path is in the change, and scripts/check_docs.py passes (98 files, 0 problems).

### Triage

None: the round raised no findings.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: c69b3ac7d60c7d9dfbff2bd5d64313816dd4d05d

[✅ LGTM]

Clean claim checked. I ran the same git range-diff (--creation-factor=100, 3dab3c16ce52..a25b41ee6fe9 against 1373cb4b7065..c69b3ac7d60c) in the worktree, and its output is byte-for-byte the same as the round's range-diff file. All 10 task commits are paired. Nine show "=". Pair 5 (aff9d61 ! a6625a7) shows only a changed hunk header in README.md (`@@ README.md: This file has no install steps...` became `@@ README.md: Later slices are planned outside this repository.`). It has no changed added or removed line and no changed file header. The new head c69b3ac7d60c is HEAD of the worktree and is the reviewed head. The last reviewed head 5fc7b89cd16e is an ancestor of the old head a25b41ee6fe9. Between them, git diff --name-only lists only docs/tasks/test-2325/code-review.md, docs/tasks/test-2325/diff-review.md and docs/tasks/test-2325/egm_lite_checklist.md, which are all in the records folder.

The moved hunk at the new head: README.md, lines 43-51. The three new links (docs/m0-answers.md, docs/threat-model.md, docs/dependencies.md) sit in the "## Links" list, after the design link. This is consistent with the new main. The install paragraph and the docs/agents.md and llms.txt links that main added are still there, and none is duplicated.

[P2] llms.txt:1 - The new main added llms.txt as "the index of the documents, for agents" (CLAUDE.md and README.md point to it). It does not list the three documents that this task adds: docs/m0-answers.md, docs/threat-model.md and docs/dependencies.md. The range-diff cannot show this gap, and no AGENTS.md rule requires the entry, so it does not block. Fix: add one line for each document to llms.txt, here or in a follow-up.

### Triage

*   [P2] llms.txt, the three new documents: PROPOSE FIX, deferred. The finding holds: `grep` finds no line for docs/m0-answers.md, docs/threat-model.md or docs/dependencies.md in llms.txt at the reviewed head. The round passed and rule 5 bars a change outside the records folder after the reviewed head, so the fix goes to followups.md.

Final verdict: LGTM
