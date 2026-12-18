# Diff review: TEST-2337

## Round 1

Reviewed head: b0da1aafd9d3a327c3f2f9efa43f99ba220baa17

[✅ LGTM]

Reviewed head: b0da1aafd9d3a327c3f2f9efa43f99ba220baa17. Checked against the checklist, the task's acceptance criteria, the design sections "Closed lists", "Check files", "The helper" (command forms and parameter rules), "Dependencies" and "4. `crates/checks/`", and AGENTS.md rules 3, 10, 11, 12, 13, 17, 18 and 20. The format rules, the state and plan logic, the address, port, account, package and plan-id forms all match `helper/seawall-helper` (including `LC_ALL=C` for the byte-order sort of `pending`). The Debian comparison follows dpkg's verrevcmp. The four acceptance cases and the other planned refusals are tested by `FormatError` variant, and the one-list tests cover the helper, the design and `crates/gateway/src/read.rs` with rename checks. `cargo test -p checks --locked` (36 passed), clippy with `-D warnings`, `cargo fmt --all --check` and `scripts/check_docs.py` pass, and `scripts/check.sh` on the clean tree ends with `check.sh: PASS b0da1aafd9d3a327c3f2f9efa43f99ba220baa17` with no `-dirty` and no `tool-skips=`. Rule 20: `cargo search` today gives `serde` 1.0.230 and `toml` 1.2.3+spec-1.1.0, and `Cargo.lock` resolves those versions. The writing audit holds an entry for each changed user-facing document and each of the three skills.

[P2] crates/checks/README.md line 9: the two bullets of "## Files" are on one line. The text "`ACCOUNTS`.*   [tests/format_tests.rs](tests/format_tests.rs): ..." gives one list item, and the second bullet marker shows as literal text or is read as emphasis. Fix: put a line break before "*   [tests/format_tests.rs]" so that each file gets its own bullet. This change alters layout only, so the audit entry needs at most a one-line update.

[P3] crates/checks/src/lib.rs line 884 (`valid_debian_version`): the epoch is checked with `e.parse::<u32>()`. That parse accepts a leading `+`, so a fixed version such as `+1:2.0` passes as a Debian version, though `deb-version(7)` defines the epoch as an unsigned integer of digits only. Fix: also require `e.bytes().all(|c| c.is_ascii_digit())`, and add `"+1:1.0"` to the `bad` list of the `debian_version_forms` unit test.

### Triage

*   [1] [P2] PROPOSE FIX (trivial): crates/checks/README.md line 9 holds both bullets of "## Files" on one line, after "`ACCOUNTS`.", so Markdown renders one list item. Fix: put a line break before "*   [tests/format_tests.rs]". Recorded in followups.md, since the round passed and a change outside the records folder needs a new round (rule 5).
*   [2] [P3] PROPOSE FIX (trivial): crates/checks/src/lib.rs line 884 checks the epoch with `e.parse::<u32>()`, which accepts a leading `+`, so `+1:2.0` passes, though deb-version(7) allows digits only. Fix: also require `e.bytes().all(|c| c.is_ascii_digit())` and add `"+1:1.0"` to the `bad` list of `debian_version_forms`. Recorded in followups.md for the same reason.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: b11eb89ea380a81359823a9f4583dbc189327573

[✅ LGTM]

Reviewed head: b11eb89ea380a81359823a9f4583dbc189327573. Reviewed only the fixes since b0da1aafd9d3a327c3f2f9efa43f99ba220baa17, that is, code-review findings 1 and 2. Fix 1: `StepType::repairs` and the new check in `check_fix` (crates/checks/src/lib.rs) refuse with `BadFinding` a finding that the step does not repair. The values match the helper's `listening` and `account_state` outputs and the new bullet in "Check files". `finding_the_step_does_not_repair` covers every value of each fact that the step does not repair, and the `restricted` value that is allowed. Fix 2: in `CheckFile::state`, a `pending` plan id finding matches any line. `can_print` still runs first, so unsorted, repeated or trailing-newline values stay `check_failed`, and `none` stays an exact match. `pending_states` covers the first line, the second line, no line, and the `check_failed` cases. The design bullet says the same. `cargo test -p checks --locked` (37 passed), `cargo clippy -p checks --all-targets --locked -- -D warnings`, `cargo fmt --all --check` and `scripts/check_docs.py` pass on the reviewed head. The fixes add or update no dependency and no user-facing document outside docs/designs/ and docs/tasks/.

[P2] docs/tasks/test-2337/egm_lite_checklist.md, "## Check file format", the `detect.finding` bullet: the parenthetical "(one value: a read of several plan ids, one per line, is a valid value that never equals it)" now contradicts fix 2 and the design. The `crates/checks/src/lib.rs` change target also still says "`Finding` when the value equals `detect.finding`" and does not name the `repairs` refusal. Fix: change the parenthetical to "a plan id finding matches when any line of the value equals it". Add to the format's `fix.step` bullets the finding that each step needs (`enabled`, `unlocked`, `non-local firewall=allowed` or `restricted`).

[P3] crates/checks/src/lib.rs `StepType::repairs`: `firewall_restrict_port` accepts `non-local firewall=restricted` as a finding. `apply` takes `restricted` as a successful result (design "The helper", line 180), and the `management-port-public` row of the check-file table says "the firewall allows it". So a file with that finding plans a fix on a port that the helper already counts as fixed. The code-review fix asked for this value on purpose, so this is not a defect. Fix, if wanted: add one sentence to the new "Check files" bullet that says why `restricted` is a finding (for example, to narrow an existing source list).

### Triage

*   [1] [P2] PROPOSE FIX (trivial): docs/tasks/test-2337/egm_lite_checklist.md, "## Check file format": the `detect.finding` parenthetical said a read of several plan ids never equals a plan id finding, which contradicts code-review fix 2 and the design. Fixed in this round, since the checklist is in the records folder (rule 5): the parenthetical now says a plan id finding matches when any line of the value equals it, the `fix.step` bullets name the finding each step needs (`enabled`, `unlocked`, `non-local firewall=allowed` or `restricted`) and the `BadFinding` refusal of `StepType::repairs`, and the `State` change target names the `pending` line match.
*   [2] [P3] PROPOSE FIX (trivial): `StepType::repairs` in crates/checks/src/lib.rs accepts `non-local firewall=restricted` for `firewall_restrict_port`, which code-review finding 1 asked for, but the design's "Check files" bullet does not say why a restricted port is a finding. Fix: add one sentence to that bullet (for example, to narrow an existing source list). Recorded in followups.md, since the round passed and a change outside the records folder needs a new round (rule 5).

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: badb02e674c331ef89cc3c13cca87d049c97ce82

[✅ LGTM]

Rebase round at reviewed head badb02e674c331ef89cc3c13cca87d049c97ce82.

Clean claim checked:
- Re-ran git range-diff --creation-factor=100 1139f107..8bb2cfc6 ea895e02..badb02e6 in the worktree. The output matches the range-diff file exactly.
- All 10 task commits are paired with "=" (no unpaired "<" or ">" lines, no changed added/removed lines, no changed file headers).
- The new head badb02e6 equals the reviewed head (worktree HEAD is badb02e6).
- The last reviewed head b11eb89e is an ancestor of the old head 8bb2cfc6.
- git diff --name-only b11eb89e 8bb2cfc6 lists only records-folder files: docs/tasks/test-2337/code-review.md, diff-review.md, egm_lite_checklist.md, followups.md. No unreviewed code sits in the old head.

The range-diff shows no change to review beyond the identical replay of the task commits onto the new base. No findings.

### Triage

No findings. The reviewer found the rebase an identical replay of the task commits, with only records-folder files changed after the last reviewed head b11eb89ea380a81359823a9f4583dbc189327573.

Final verdict: LGTM
