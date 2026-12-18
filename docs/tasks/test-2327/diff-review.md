# Diff review: TEST-2327

## Round 1

Reviewed head: b5e3b1673ef71e6c31307fead4a6e9af227b41f6

[✅ LGTM]

Reviewed head: b5e3b1673ef71e6c31307fead4a6e9af227b41f6, against the merge base 3dab3c16ce52301c34e0f825c9ffebc016ad9d83.

Each of the nine follow-ups of the Macro task maps to a change target, and the diff carries each one out as the checklist describes:

- Follow-up 1, `package_version` states: `helper/seawall-helper` (`fact_package_version`, the awk block near line 795) counts `installed`, `triggers-pending`, `triggers-awaited`, `half-configured` and `unpacked`, skips `not-installed` and `config-files`, and exits 1 for any other state. I checked this with a stub `dpkg-query` that printed `unpacked`, `config-files`, `half-installed`, two installed lines with different versions, `triggers-pending` with a `not-installed` line, and an unknown state. Each input gave the result that the checklist, the design's "Closed lists" and the `helper/install.md` fact table describe.
- Follow-up 2, tags: the UNVERIFIED and ACK tags are gone from `docs/tasks/test-2318/egm_lite_checklist.md`, and each is replaced by a pointer to its evidence. Only the `nftables` default-install tag stays, as the checklist intends.
- Follow-up 3, placed items: "What the tool places on a target" has rows for the home folders and the key files, and the "Uninstall" bullet names them too. They match `helper/install.md`, which uses `useradd --create-home --home-dir /var/lib/<account>` and the same `authorized_keys` options.
- Follow-up 4, `apt-get update`: step 1 of `helper/install.md` now runs it.
- Follow-up 5, the marker exit status: `cannot` now writes its reason line to fd 3, which points at the captured stdout. `fact_reason` finds that line, and `run_fact` and `read_fact` treat it as the failure. In write mode, fd 3 is stderr outside the subshell (`enter_write_mode`), and the subshell changes it only for itself. So `quit` is not affected. The value `seawall-helper:` cannot occur as a real fact value.
- Nit 1, `ct state vmap`: `ctvmap` and `addrule` handle it. With stub `ss` and `nft`, `ct state vmap { invalid : drop, established : accept, related : accept }` gives `blocked`, and a map with `new : accept` gives `allowed`.
- Nit 2, sudo rule: `helper/sudoers.d/seawall` adds a rule for each mode word alone. A sudoers command with arguments must match them exactly, so these rules admit only the bare mode word.
- Nit 3, address family: the `rf` family and the `walk(c, F, ...)` change handle it. With the stubs, an `ip6 saddr` accept gives `blocked` on an IPv4-only listener and `restricted` on a dual-stack one. `ip6 nexthdr tcp accept` on a dual-stack listener gives `allowed`, and `ip daddr` gives `allowed`. All of these match the design.
- Follow-up 9, Ubuntu evidence: it is recorded in the checklist section "Fact commands for docs/m0-answers.md".

`perform_firewall` now also accepts `non-local firewall=blocked` after the step. Before this change, an IPv6-only list gave `restricted` there, so no case that passed before now fails, and the lock-out risk is the same as before. The design and `helper/install.md` say the same in both places.

Checks run at the head: `shellcheck helper/seawall-helper` passes, `scripts/check_docs.py` reports 0 problems, and `helper/tests/refused_input.sh` reports PASS for 324 cases.

[P2] `helper/seawall-helper` (`ctvmap` and `hfield` near lines 573-597, the `walk` family test near line 659, and the `fact_package_version` awk near lines 798-808): the new parser and state logic is checked only by manual container runs recorded in the checklist. No repeatable test covers it, and `helper/tests/refused_input.sh` tests only refused input. A later change to `nft_awk` could break the vmap or family rules without notice. Fix (follow-up): add a shell test under `helper/tests/` that runs the helper with stub `ss`, `nft` and `dpkg-query` on a temporary `PATH` copy, using the cases of the checklist section "Fact commands for docs/m0-answers.md" (vmap forms, `ip`/`ip6` lists on `0.0.0.0`, `[::]` and `*` listeners, and the dpkg states), and run it from `scripts/check.sh` step 9.

[P3] `helper/seawall-helper` `perform_firewall` (near line 1183): the step never reads `listening` before it runs. So a port that another ruleset already shows as `blocked` or `restricted` passes the check after the step even when the step's own table has no effect. Accepting `blocked` makes this gap slightly wider than it was with `restricted` alone. This is a known limit that predates this task. Fix (follow-up, optional): record the `listening` value before the step and require a change from `allowed`, or state the limit in "The helper".

### Triage

*   [P2] No repeatable test for the `ctvmap`, family and `fact_package_version` logic: PROPOSE FIX as a follow-up. A stub-based shell test under `helper/tests/` is a new test file outside this task's change targets, and the round passed, so this step changes nothing outside the records folder (rule 5). Recorded in followups.md.
*   [P3] `perform_firewall` does not read `listening` before the step: PROPOSE FIX as a follow-up. The gap predates this task, as the reviewer says. Recorded in followups.md.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 7fa6c37ac55e616710e737999ef45c6e62f19f3d

[✅ LGTM]

Fix-diff round: reviewed head 7fa6c37ac55e616710e737999ef45c6e62f19f3d, change `git diff b5e3b1673ef71e6c31307fead4a6e9af227b41f6` (the code-review fixes only).

Outside the records folder, the fix changes one sentence in three places. "no entry of a family that the listener serves" now reads "no entry of any family that the listener serves" in:

- `helper/install.md` line 153, the `firewall_restrict_port` row
- `docs/designs/seawall.md` line 180, section "The helper"
- the `perform_firewall` comment in `helper/seawall-helper` (lines 1186-1187)

The new wording matches the code. The END block of `nft_awk` (`helper/seawall-helper` lines 747-753) prints `blocked` only when `nb == cnt`, which means every served family's `fam_state` is `blocked`. With a single blocked family and another family that is restricted, it prints `restricted`. A grep of `helper/` and `docs/designs/` finds no other copy of the old wording. The fix changes no code, so the behavior is the same.

The records changes are consistent. `code-review.md` holds the skill output and a triage, and does not yet end with `Blocking issues: none`, which a later step adds (rule 3). `followups.md` records the P2 and P3 of diff round 1 and the code review's pre_existing finding. The checklist's "Writing audit" has an entry for the edited `helper/install.md` row that covers all three skills. The "## Code-review fixes" section names the fix and the findings left open.

Checks run at the head: `shellcheck helper/seawall-helper` passes, and `scripts/check_docs.py` reports 0 problems in 95 files.

No findings.

### Triage

None: the round has no findings.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: dcaf5fae7c7e1242219ad24c1bc1cfc463c35cbe

[✅ LGTM]

Clean-claim check for this (rebase) round, reviewed head dcaf5fae7c7e1242219ad24c1bc1cfc463c35cbe:

*   I reran `git range-diff --creation-factor=100 3dab3c16ce52301c34e0f825c9ffebc016ad9d83..db6e197fc419be1d917721e460ba6e659f180a94 be2caea71e6bbace6d0afddf4bd4b447f73e3c64..dcaf5fae7c7e1242219ad24c1bc1cfc463c35cbe` in the worktree. Its output is identical to the range-diff file: all 9 task commits pair as `=`, with no unpaired commit (`<` or `>`), no changed added or removed line and no changed file header line.
*   Both ranges hold 9 commits. The new base be2caea is the merge base of the new head and `origin/main`, and the old base 3dab3c1 is the merge base of the old head.
*   The new head dcaf5fae7c7e1242219ad24c1bc1cfc463c35cbe equals the reviewed head and the worktree `HEAD`, and the tree is clean, so no commit follows the rebase.
*   The last reviewed head 7fa6c37ac55e616710e737999ef45c6e62f19f3d is an ancestor of the old head db6e197. `git diff --name-only 7fa6c37 db6e197` lists only `docs/tasks/test-2327/code-review.md`, `docs/tasks/test-2327/diff-review.md` and `docs/tasks/test-2327/egm_lite_checklist.md`, all in the records folder, so the old head holds no unreviewed code.
*   The commits that `main` gained between the two bases touch `docs/designs/seawall.md` and add `helper/README.md`, but none of the task's lines changed in the range-diff. The new `helper/README.md` text on `inspect` and `sudoers.d/seawall` agrees with the task's changes.

No findings.

### Triage

None: the reviewer confirmed the clean claim and raised no findings.

Final verdict: LGTM
