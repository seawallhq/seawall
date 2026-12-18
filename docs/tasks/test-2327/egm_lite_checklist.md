# Checklist: M0-F follow-ups: helper inspect mode

Macro task: 01a283ed-25d0-7859-bb3f-7c4694aac239
Task id: test-2327
Branch: task/test-2327
Review baseline: 3dab3c16ce52301c34e0f825c9ffebc016ad9d83
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "What the tool places on a target", "The helper" and "Closed lists"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 6, shellcheck on `helper/seawall-helper`, and step 9, `helper/tests/refused_input.sh`), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change)

## Goal

Close the nine open follow-ups that the reviews of M0-F (TEST-2318) left in [docs/tasks/test-2318/followups.md](../test-2318/followups.md). Each item is fixed, or recorded below as contested with evidence. The facts keep their names, their argument rules and the exit codes 0, 1 and 64, so the gateway's `inspect` client ([crates/gateway/src/read.rs](../../../crates/gateway/src/read.rs)) does not change.

## Dependency

M0-F (TEST-2318) merged as 0b5e1a3, and M0-G (TEST-2319), which also changes `helper/seawall-helper`, merged as 720e4f9. Both are on `main` at the review baseline 3dab3c1, where the branch starts.

## Change targets

- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `fact_package_version` (follow-up 1, P2): read every line of `dpkg-query -W -f='${db:Status-Status} ${Version}\n' <name>`. The statuses `installed`, `triggers-pending`, `triggers-awaited`, `half-configured` and `unpacked` have the package's files on disk and count as installed, so their version is the value. `not-installed` and `config-files` lines are skipped. Any other status (`half-installed`, or a form the helper does not know) exits 1. Counted lines with different versions still exit 1, and no counted line gives `not-installed`.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `cannot`, `run_fact` and `read_fact` (follow-up 5, P3): drop the marker exit status 113 (`reason_given`). Inside the fact subshell, fd 3 goes to the captured stdout of the subshell. `cannot` writes its reason line `seawall-helper: cannot read <fact>: <reason>` to fd 3 and exits 1. Because fd 3 is inherited, the line reaches the capture also from a nested command substitution. No fact value starts with `seawall-helper:`, so `run_fact` prints the value only when the subshell exited 0 and the capture holds no line with that prefix. Otherwise it prints the first such line on stderr, or the generic "a command failed" reason when there is none, and exits 1. `read_fact` (used by `apply`) keeps the same rule and drops the reason. The comments say why the marker is a line and not an exit status.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `nft_awk`, verdict maps (code-review nit 1): a rule whose only verdict is a `ct state vmap { ... }` with literal keys counts as an accept only for the keys that map to `accept`. When every such key is `established` or `related`, the rule does not match the port, as a `ct state established,related accept` rule does not. Any other `vmap` (on another selector, a named map, a key list the parser cannot read, or a `jump`/`goto` value) still counts as matching, so the helper stays on the side of `allowed` when unsure.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `nft_awk`, address family (code-review nit 3): `addrule` records the family of a rule's `ip` or `ip6` header matches (`ip saddr`, `ip daddr`, `ip protocol`, `ip6 saddr`, `ip6 nexthdr` and so on). `walk`, run by `fam_state` for one family, skips a rule, and a jump path through it, whose match is of the other family. A rule with both `ip` and `ip6` matches matches neither family. `fam_state` passes the family to `walk`. This changes `listening` and the checks of the `firewall_restrict_port` step of `apply`, which read the same parser through `read_fact`.
- [ ] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `perform_firewall` (spec review round 1, finding 1): the check after the step accepts `non-local firewall=restricted` or `non-local firewall=blocked`. Both mean that no address outside the list can open a connection to the port. `blocked` is the result when the list holds no entry of a family that the listener serves, for example an IPv6-only list on a port that listens only on `0.0.0.0`, because with the family rule the IPv4 side has no counted accept under the table's `policy drop` chain. `allowed`, `local-only`, `not-listening` read after the step as before, and an unreadable fact, still restore the table as today.
- [ ] [helper/sudoers.d/seawall](../../../helper/sudoers.d/seawall) (modify, code-review nit 2): add a rule for each mode with no word after it (`/usr/local/sbin/seawall-helper inspect` for `seawall-read`, and `apply`, `confirm` and `reverse` alone for `seawall-write`), so that a mode with no further word reaches the helper and gets its exit 64. Inputs that match no rule still get sudo's refusal, exit 1 and "sudo: a password is required": no mode at all (an empty `SSH_ORIGINAL_COMMAND`), an unknown mode, and a mode of the other account. The comment of the file names them. The form is the one that `visudo -cf` accepts and that `sudo -n` matches for the mode word with no other argument on sudo 1.9.16p2 (Debian 13) and 1.9.15p5 (Ubuntu 24.04), checked in the containers. The comment of the file says why.
- [ ] [helper/install.md](../../../helper/install.md) (modify, rule 18): step 1 runs `apt-get update` before `apt-get install` (follow-up 4, P3). The permission-rule text of step 4 names the rules for a mode with no further word, and the inputs that still get sudo's refusal with exit 1 (no mode, an unknown mode, the other account's modes). The `firewall_restrict_port` row of the step table says that the check after the step accepts `restricted` or `blocked`, and `blocked` when the list holds no entry of a family that the listener serves. The `package_version` row of the fact table says which package states count as installed and that any other state exits 1. The paragraph under the fact table that explains the firewall part of `listening` gets the two sentences that the design gets: a `ct state` verdict map that accepts only `established` and `related` does not count, and a rule limited to one address family counts only for that family. The writing audit covers that paragraph.
- [ ] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): "What the tool places on a target" gets rows for the home folders `/var/lib/seawall-read` and `/var/lib/seawall-write` and their `.ssh/authorized_keys` files, which hold the tool's read and write keys with the options `restrict,command="set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND"`, removed by the same uninstall commands (follow-up 3, P2). The "Uninstall" bullet names the home folders and their key files too, so that the table and the bullet agree. "Closed lists" says which package states `package_version` counts as installed. "The helper" or "Closed lists" says that a `ct state` verdict map that accepts only `established` and `related` does not count, and that a rule limited to one address family counts only for that family. The permission-rule row names the rules for a mode with no further word and the inputs that still get sudo's refusal. The step-type text of "The helper" says that the check of `firewall_restrict_port` accepts `restricted` or `blocked`.
- [ ] [docs/tasks/test-2318/egm_lite_checklist.md](../test-2318/egm_lite_checklist.md) (modify, follow-up 2, P2): in the Change targets, replace the UNVERIFIED tags on `sshd -T` and `/run/sshd`, the `passwd -S` form, ufw through `nft list ruleset`, and the ACK tag on the `pending` timer name, with a pointer to the evidence: the matching bullet of its section "Fact commands for docs/m0-answers.md", and for the timer name the "The helper" section of the design and M0-G (TEST-2319), which uses it. The UNVERIFIED tag on the `nftables` default install stays, because that record's "Fact commands" section says the question stays open. The other text of that merged record stays as it is. Its "Fact commands" section gets one line that points to the Ubuntu 24.04 results in this checklist.
- [ ] Section "Fact commands for docs/m0-answers.md" of this checklist (fill during exec, follow-up 9, P2): on Ubuntu 24.04 (OpenSSH 9.6p1, nftables 1.0.9) and on Debian 13 (OpenSSH 10.0p1, nftables 1.1.3), the output of `sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|usepam) '`, the `Match` keywords that `ssh_password_login` reads (`PasswordAuthentication`, `KbdInteractiveAuthentication`, `ChallengeResponseAuthentication`), and the outcome of the fact for each case, and the `nft list ruleset` output of a table with `flags dormant` and the `listening` outcome under it.
- [ ] Section "Writing audit" of this checklist (fill during exec): `helper/install.md` is a user-facing document, so it gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per skill.
- [ ] [docs/tasks/test-2318/followups.md](../test-2318/followups.md) is a merged record and stays as it is. This checklist and the reviews of this task record each item's outcome.
- [ ] Run `shellcheck helper/seawall-helper`, `dash -n helper/seawall-helper`, `bash helper/tests/refused_input.sh`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

Docker runs on the build machine. As in M0-F, throwaway `debian:13` and `ubuntu:24.04` containers with systemd as PID 1 and `--privileged`, with the helper and the rule installed by the code blocks of `helper/install.md` (step 1 now with `apt-get update`) and the facts read over SSH as `seawall-read` with the read key. Nothing about the containers is committed.

*   `package_version` on both: `openssh-server` gives its version and `nosuchpackage` gives `not-installed`. A package whose status in the container's `/var/lib/dpkg/status` is set by hand to `triggers-pending`, `half-configured` or `unpacked` gives its version. The test keeps a copy of the file and restores it. `config-files` gives `not-installed`. `half-installed` exits 1.
*   `cannot` and `run_fact`: `listening 22` with `nft` moved away exits 1 with the reason "nft list ruleset failed" on stderr. A stub command that exits 113 and ends the fact subshell through errexit with no `cannot` call (an `awk` wrapper at `/usr/bin/awk`, restored after, that exits 113, read by `listening 22` and `package_version openssh-server`) exits 1 with the generic "a command failed" reason on stderr. The current helper prints no reason in that case, so the test fails before the change. `ssh_password_login` with an `Include` inside a `Match` block exits 1 with its own reason. Every success case prints one value and nothing on stderr.
*   `listening`, verdict maps, on both, under an `inet` input chain with `policy drop`: `ct state vmap { invalid : drop, established : accept, related : accept }` with `tcp dport 22 accept` gives `8080` `blocked` and `22` `allowed`. `ct state vmap { new : accept, established : accept }` gives `8080` `allowed`. `tcp dport vmap { 22 : accept }` gives `8080` `allowed` (unsure, so `allowed`).
*   `listening`, family, on both, a `[::]:22` or `*:22` listener under an `inet` drop chain: `ip6 saddr fd00::/8 tcp dport 22 accept` alone gives `blocked` for a `0.0.0.0:22` listener and `restricted` for a `[::]:22` listener. `ip saddr 10.0.0.0/8 tcp dport 22 accept` plus `ip6 saddr fd00::/8 tcp dport 22 accept` gives `restricted` for a dual-stack listener. A jump from an `ip6 saddr` rule to a chain with `tcp dport 22 accept` counts for IPv6 only.
*   The M0-F `listening` cases (no rules, `ct state new accept`, `ip saddr` only, a jump path, `flags dormant`, ufw on Ubuntu with `allow` and `limit`) give the same values as before. The `firewall_restrict_port` apply, confirm and reverse cases of M0-G give the same results.
*   `firewall_restrict_port`, family, on both: an IPv6-only list on a port that listens only on `0.0.0.0` gives `non-local firewall=blocked` after the step, `apply` exits 0 and keeps the table, and IPv4 connections to the port are dropped. An IPv4-only list on a port that listens only on `[::]` with `IPV6_V6ONLY` (for example `socat TCP6-LISTEN:<port>,ipv6only=1`) gives the same. A list of both families on a dual-stack listener gives `restricted`. `reverse` restores `allowed` in each case.
*   sudo rule: as `seawall-read`, `sudo -n /usr/local/sbin/seawall-helper inspect` reaches the helper and exits 64 with "inspect needs a fact". Over SSH with the read key, `inspect` alone exits 64, and no mode (an empty command) and an unknown mode exit 1 with sudo's refusal. As `seawall-write`, `apply`, `confirm` and `reverse` alone exit 64. `seawall-read` still cannot run `apply`, `confirm` or `reverse`, and `sudo -l` lists only its rules. `visudo -cf` accepts the file on both.
*   install.md step 1 runs on a fresh container with empty package lists.
*   The Ubuntu 24.04 and Debian 13 `sshd -T` and `flags dormant` runs of the item above, recorded in "Fact commands for docs/m0-answers.md".
*   `helper/tests/refused_input.sh` passes as a normal user on the build machine and with `--on-target` in both containers.

## Fact commands for docs/m0-answers.md

To be filled during exec.

## Writing audit

To be filled during exec.

## Pre-review exclusions

*   No new dependency and no pin change: the container images are test inputs, as in M0-F, so rule 20 does not apply.
*   `docs/m0-answers.md` does not exist yet. Its task reads the "Fact commands" sections of the M0-F checklist and of this one.
*   `package_version` keeps its value forms (a version or `not-installed`). A package that is not yet configured is reported with the version on disk, which is what a version check needs.
*   A `vmap` on anything but `ct state` and a named map stay "matching", as the M0-F rules say: the helper reports `allowed` when unsure.
*   The `meta nfproto` match is not read as a family limit. A rule limited that way still counts for both families, which errs toward `allowed`.
*   The other follow-ups of earlier tasks are out of this task.

Spec review: required

## Handoff

*   Step done: triage of spec review round 2 (LGTM, 1 P2 and 1 P3, both fixed in this checklist).
*   Head: the commit "docs: triage of spec review round 2 of TEST-2327".
*   Next step: exec of the change targets.
*   Files to read: egm_lite_checklist.md, spec-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
