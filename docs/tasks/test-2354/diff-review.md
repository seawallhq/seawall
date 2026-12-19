# Diff review: TEST-2354

## Round 1

Reviewed head: 965f314a2705a9426a975e84831bbfd241c20336

[✅ LGTM]

Reviewed head 965f314a2705a9426a975e84831bbfd241c20336 against the merge base 572dee0 (17 files). `cargo test --locked -p gateway -p cli` passes at the head.

Checked against the code:
- Item 1: `plan` in crates/gateway/src/main.rs keeps the refusals before any connection in the order of the decisions. It moves the human-only path to `advise` (no reservation, no plan id, check line with `corr` null, a refusal line with `detail`, and `lines` and `detail` in the response). `check_flow::fits` and `check_flow::advice` match the decisions and have unit tests for both forms. When the refusal write fails, the `record_failed` response is kept. The gateway test covers the finding, the free target, `not_a_finding` at the fixed version, and `argument_not_in_file` with no connection. The CLI prints the lines, `advice:`, the human-only sentence and the fingerprint, and the CLI tests cover the case with no detail and `--json`. retest.rs already counts `fix_plan` check lines, so the claim about the human-only pair holds.
- Items 2 and 3: `scope::load` and `read::load_key` / `with_ssh` in main.rs and `recover` match the per-file lists. `fix_reverse` reads only the scope file.
- Items 4 and 5: `Inner::pending` in fix_flow.rs checks `plan_not_pending` before `plan_expired`. `start_approve` checks pending, then `stopped`, then `room_to_run` (`executor_busy`). The design and docs/agents.md now say this.
- Item 7: the `helper_failed` forms match `read::outcome` in crates/gateway/src/read.rs. Any other one-line value is `helper_checksum_mismatch` in the gateway gate and in the executor gate (crates/executor/src/main.rs, `installed != expected`). This settles the Known risk.
- Items 6 and 8 to 15 match the helper, range/test-m2.sh (the cases it does not send), scripts/check.sh (step `helper-tests`, no build step), up.sh, check-integration.sh and integration.yml.

[P3] range/README.md (the new paragraph after the list of run files): the paragraph lists the secrets in `<dir>/run/` as `read_key`, `write_key`, `<name>.host_key` and the guest password. range/up.sh also writes the password and the key material into `<name>.provision.env` and `<name>.user-data` (`sed 's/^/    /' "$run/$name.host_key"`), and the guest password goes into a file named `guest_password`. Fix: write "among them", or name `guest_password` and the per-machine `provision.env` and `user-data` files, so that the list does not read as complete.

### Triage

*   [1] [P3] PROPOSE FIX: range/up.sh writes the guest password to `<dir>/run/guest_password` (line 250) and to `<dir>/run/<name>.provision.env` (lines 278 to 293), and `<dir>/run/<name>.user-data` carries the provision files (lines 310 to 322). The paragraph on secrets in range/README.md (line 93) names neither file. The fix goes to followups.md: this round passed, and a change outside the records folder would need a new round (rule 5).

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: c10f049592902bf3be1e9c0ee51640c18fdbc887

[✅ LGTM]

Reviewed the fixes since 965f314a2705a9426a975e84831bbfd241c20336, at head c10f049592902bf3be1e9c0ee51640c18fdbc887 (AGENTS.md, range/README.md and the records in docs/tasks/test-2354/).

Checked against the code:
- Code-review finding 1: AGENTS.md line 3 now reads "The check library comes first:", which matches README.md and llms.txt. No other live document in the worktree still says "after M2 closes". The phrase is left only in docs/tasks/test-2352/egm_lite_checklist.md, a past task record.
- Code-review finding 2: the new list in range/README.md matches range/up.sh. `read_key` and `write_key` come from lines 246 to 247, and `<name>.host_key` from line 271. `guest_password` comes from line 250. `<name>.provision.env` (lines 285 to 293) holds the password only for a planted machine, because line 283 writes an empty value for a clean one, and the README says "of a planted machine". `<name>.user-data` holds the private host key (line 305) and embeds `provision.env` (line 310). `<name>.seed.img` holds a copy of `user-data` (line 326). The sentences on `down.sh`, committing and `.gitignore` are kept unchanged, and only the paragraph breaks moved.
- Writing audit: range/README.md has a new entry for the edit after code-review finding 2, which covers all three skills. AGENTS.md is outside rule 18. The audit changed no fact, path or link.
- followups.md says that the P3 item of round 1 was fixed as code-review finding 2, and the checklist section "## Code-review fixes" records both fixes.

No dependency changed. No [⚠️ UNVERIFIED] or [⏳ ACK] tag is left open.

### Triage

No findings. The reviewer reported none, so there is nothing to fix and no follow-up.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: cc71aaca7b10ad958eeaec7702c29e0a3880c326

[✅ LGTM]

Rebase round at reviewed head cc71aaca7b10ad958eeaec7702c29e0a3880c326.

Clean claim checked:
- Re-running git range-diff --creation-factor=100 572dee0..f4bcf27 5ab8f82..cc71aac in the worktree gives output identical to the range-diff file.
- All 10 task commits are paired with "=": no unpaired commit, no changed added or removed line, no changed file header.
- The new head equals the reviewed head (the worktree HEAD is cc71aac), and origin/main is the new base 5ab8f82.
- The last reviewed head c10f049 is an ancestor of the old head f4bcf27. git diff --name-only c10f049 f4bcf27 lists only records-folder files (docs/tasks/test-2354/code-review.md, diff-review.md, egm_lite_checklist.md), so the old head holds no unreviewed code.

Main between the bases brought one commit (TEST-2355: docs/check-library-answers.md and docs/tasks/test-2355/*). None of those files is one the task touches, and none conflicts with the task's documentation changes.

No findings.

### Triage

No findings. The reviewer reported none, so there is nothing to fix and no follow-up.

Final verdict: LGTM
