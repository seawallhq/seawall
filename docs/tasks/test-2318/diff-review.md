# Diff review: TEST-2318

## Round 1

Reviewed head: 5478cb04fe6f1b9b3da30563e167e805ac9e0a7c

[✅ LGTM]

[P2] helper/seawall-helper:329-362 (nft_awk, addrule): the rule is cut into tokens on blanks without regard to quoted strings. Only `comment "..."` is removed first. So a quoted argument that holds blanks can give false match keywords. For example, with port 8080 under an `inet` input chain with `policy drop`, the rule `tcp dport 8080 log prefix "x udp dport " accept` gives `non-local firewall=blocked`: the token pair `udp dport` inside the prefix sets `nm`. I ran `nft_awk` alone on that ruleset to check. A wrong value this way round (blocked when the port is open) is the one the design says the helper must avoid. Fix: before you cut the rule into tokens, replace every quoted string with one token that has no blanks, such as `gsub(/"[^"]*"/, "\"q\"", s)` after the iif/iifname values are read, or blank out the inside of every quoted string except the value after `iif`/`iifname`.

[P2] helper/seawall-helper:489-515 (fact_package_version): only the status `installed` counts. A package in `triggers-pending`, `triggers-awaited`, `half-configured` or `unpacked` has its files on disk, but the fact prints `not-installed`. The first two states are normal while apt runs. A package check that runs at that moment would then miss a vulnerable version (CUJ 4). This contradicts "never prints a guessed value". Fix: treat the triggers-* and half-configured states as installed, or exit 1 for any status other than `installed`, `not-installed` and `config-files`. Update the checklist line and the "Closed lists" text to match.

[P2] docs/tasks/test-2318/egm_lite_checklist.md:26-34 (Change targets): [⚠️ UNVERIFIED] tags remain on `sshd -T` and `/run/sshd`, on the `passwd -S` form and on ufw through `nft list ruleset`. The [⏳ ACK] tag on the `pending` timer name also remains. The section "Fact commands for docs/m0-answers.md" now gives evidence for each of the three UNVERIFIED tags, and the design now states the timer name and the plan id form. Fix: delete those tags, or mark them verified with a pointer to the evidence. Keep the `nftables` default-install tag only if it stays open, and say that step 1 of `helper/install.md` settles the risk.

[P2] docs/designs/seawall.md:139-150 ("What the tool places on a target"): `helper/install.md` now places more on each target: the home folders `/var/lib/seawall-read` and `/var/lib/seawall-write`, and an `.ssh/authorized_keys` file in each with the `restrict,command=...` forced command. The table does not list them, so the uninstall commands that `seawall uninstall` prints will miss them (rule 18). Fix: add rows for the two home folders and the authorized keys, with their paths and the forced command, removed by the same uninstall commands.

[P3] helper/install.md:16-18 (step 1): `apt-get install` runs without `apt-get update` first. On a fresh install or a cloud image with empty or stale package lists, it fails. Fix: run `apt-get update` first.

[P3] helper/seawall-helper:28-39,577-600 (cannot, run_fact): the marker exit status 113 is also a status a fact command could return under `set -e`. If one did, the helper would exit 1 with no reason on stderr. Fix: have `cannot` write a marker on fd 3 and test that marker, or pick a status that no command in the helper returns, and say why in the comment.

### Triage

*   [1] [P2] PROPOSE FIX, deferred to `followups.md`: `nft_awk` cuts a rule into tokens without regard to quoted strings other than `comment "..."`, so a `log prefix` that holds `udp dport` can give `blocked` for an open port. Fix: replace each quoted string with one blank-free token after the `iif`/`iifname` values are read.
*   [2] [P2] PROPOSE FIX, deferred to `followups.md`: `fact_package_version` counts only the status `installed`, so a package in `triggers-pending`, `triggers-awaited`, `half-configured` or `unpacked` prints `not-installed`. Fix: treat those states as installed, or exit 1 for any status other than `installed`, `not-installed` and `config-files`, and update the checklist and "Closed lists" text.
*   [3] [P2] PROPOSE FIX, deferred to `followups.md`: the Change targets keep `[⚠️ UNVERIFIED]` tags that the section "Fact commands for docs/m0-answers.md" now settles, and an `[⏳ ACK]` tag on the `pending` timer name that the design now states. Fix: remove the tags or point to the evidence.
*   [4] [P2] PROPOSE FIX, deferred to `followups.md`: the design table "What the tool places on a target" does not list `/var/lib/seawall-read`, `/var/lib/seawall-write` and their `.ssh/authorized_keys` files with the forced command, which `helper/install.md` places. Fix: add rows for them, removed by the same uninstall commands.
*   [5] [P3] PROPOSE FIX, deferred to `followups.md`: step 1 of `helper/install.md` runs `apt-get install` without `apt-get update`. Fix: run `apt-get update` first.
*   [6] [P3] PROPOSE FIX, deferred to `followups.md`: the marker exit status 113 of `cannot` can also come from a fact command, which then exits 1 with no reason. Fix: signal through a marker on fd 3, or pick a status no command returns and say why.

The round passed, so no fix goes in this round: a change after the reviewed head needs a new round (rule 5).

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 3d56bcd07cf9348415cf7c9617f78bf95a4742b3

[✅ LGTM]

Scope: the fixes since 5478cb04 (code-review fixes [1], [2] and [3]), at head 3d56bcd0. I ran the `nft_awk` program of helper/seawall-helper (lines 279-504) with `port=8080 fams=4` on small rulesets. `tcp dport 8080 log prefix "{in " accept` and `log prefix "}x"` under `policy drop` give `allowed`. `iifname "lo" accept` still gives `blocked`, and `iifname "eth*" tcp dport 8080 accept` gives `allowed`. `jump "my-ch"` still reaches its chain. A table with `flags dormant` gives `allowed`. A dormant `inet` table next to an active `ip` drop table gives `blocked`. A set with `flags interval` is skipped and does not mark its table dormant. The `fact_ssh_password_login` branches (`yes *`, `no yes yes`, and Match K only under `no no yes`) agree with the checklist, `helper/install.md` and the design's "Closed lists" text.

[P2] docs/tasks/test-2318/egm_lite_checklist.md, section "Fact commands for docs/m0-answers.md", `ssh_password_login` bullet: the bullet still records only "the `passwordauthentication` line" of `sshd -T`. After fix [3] the fact also needs exactly one `kbdinteractiveauthentication` line and one `usepam` line, and it reads `KbdInteractiveAuthentication` and `ChallengeResponseAuthentication` in `Match` blocks. The "Code-review fixes" entry [3] says that both lines are present on Debian 13 (OpenSSH 10.0p1). It says nothing about Ubuntu 24.04 (OpenSSH 9.6p1). The helper exits 1 when either line is missing, so this record backs an acceptance criterion: "each fact prints one of its documented values on Debian 13 and Ubuntu 24.04", with the command recorded for each distribution. Fix: run `sshd -T | grep -E '^(kbdinteractiveauthentication|usepam) '` on Ubuntu 24.04. Update the bullet with the three lines that are read, the Match keywords, and the outcome on both distributions. Fix [2] has the same gap: it checked `flags dormant` printing with nftables 1.1.3 (Debian 13) only. Note in the same section whether nftables 1.0.9 (Ubuntu 24.04) prints the flag on its own line too.

[P3] docs/tasks/test-2318/followups.md line 3: the first entry says "Done in this task by code-review fix [1]", but it is still listed as an open follow-up. Fix: remove the entry, or mark it closed so that the task that reads followups.md does not pick it up.

### Triage

*   [1] [P2] PROPOSE FIX, deferred to `followups.md`: the `ssh_password_login` bullet of "Fact commands for docs/m0-answers.md" records only the `passwordauthentication` line of `sshd -T`. After code-review fix [3] the fact also reads the `kbdinteractiveauthentication` and `usepam` lines and the `Match` keywords, and the record has evidence for Debian 13 only. The `flags dormant` output of fix [2] is checked on nftables 1.1.3 (Debian 13) only. The fix needs a run on Ubuntu 24.04, which this step cannot do. Fix: run `sshd -T | grep -E '^(kbdinteractiveauthentication|usepam) '` and an `nft list ruleset` with a dormant table on Ubuntu 24.04, and update the bullet with the lines read, the `Match` keywords and the outcome on both distributions.
*   [2] [P3] PROPOSE FIX, fixed in this round in the records folder: the first entry of `followups.md` says it is done by code-review fix [1] but was still listed as open. The entry is now marked closed.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 1f9f9c80f5b52a6f4d7918b389e7f70a9219fa2e

[✅ LGTM]

Change: (rebase) round after a clean rebase, reviewed at head 1f9f9c80f5b52a6f4d7918b389e7f70a9219fa2e.

Clean claim checked:
- Re-running git range-diff --creation-factor=100 e30ef49..39b9047 bf7a6c7..1f9f9c8 in the worktree gives the same output as the range-diff file (the only difference is a trailing newline).
- All 9 task commits pair as "=": no unpaired commit (no < or > line), no changed added or removed line, no changed file header.
- The new head 1f9f9c8 equals the worktree HEAD and the reviewed head. bf7a6c7 is the current origin/main and the merge base.
- The last reviewed head 3d56bcd is an ancestor of the old head 39b9047. git diff --name-only 3d56bcd 39b9047 lists only records files: docs/tasks/test-2318/{code-review.md,diff-review.md,egm_lite_checklist.md,followups.md}. No unreviewed code.

Semantic check across the rebase: main added two commits (TEST-2314, TEST-2316). They touch AGENTS.md rule 19 (a link to SECURITY.md), docs/designs/seawall.md (the dependency table and the crates/evidence file list) and the evidence crate. None of these overlaps the helper, the "The helper" section or the "Closed lists" section that this task edits. No finding.

### Triage

No findings: the reviewer checked the clean rebase claim and the main commits it brings in, and found nothing.

The round passed, so nothing changes outside the records folder.

Final verdict: LGTM
