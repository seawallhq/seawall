# Server exposure checker with reversible fixes

*   **Author:** Filipe Oliveira
*   **Status:** In Review
*   **Date:** 2026-12-17

--------------------------------------------------------------------------------

## Overview

This document designs Seawall as a whole.
The other documents in `docs/designs/` describe its parts in depth, and each marks what is not built yet.

Seawall is a self-hosted tool for an organisation that has no security team but has a person who administers its Linux servers.
It checks those servers from the inside for a small set of weaknesses that automated attackers use, applies a reversible fix after a person approves it, reverses the fix if a health check fails, re-tests on a timer, and writes every action to a record that can be verified without the tool.

Seawall calls no model and runs no attack agent today.
[models_local_operation.md](models_local_operation.md) specs model drafting of check files, which is not built yet.

## Vocabulary

*   **Operator:** the person who installs and runs the tool.
    An operator can view and plan.
*   **Approver:** a person allowed to approve a fix.
    The operator can also be an approver.
*   **Target:** a server named in the scope file.
*   **Scope file:** the list of targets the tool is allowed to touch.
*   **Helper:** a static binary the operator installs on each target.
    It is the only thing the tool's accounts are allowed to run there.
*   **Check:** one `[[check]]` entry of an area file of `checks-library/`.
    It pairs a way to detect a weakness with its fix.
    The reverse of that fix and the health checks come with the step type.
*   **Step type:** one of the closed list of actions the helper can perform.
*   **Finding:** the result of running a check against a target.
*   **Plan:** the steps proposed to fix one finding on one target.
*   **Fix card:** the description of a plan shown to the approver before the approval.
    A line that the approver's signature does not cover ends with `(not signed)`.
*   **Plan block:** eleven lines, the version line `seawall-plan 2` and the ten lines that name one plan's target, its host key, the plan id, the finding, the step, its words, the guard delay, the checksum of the recipe, an expiry and a one-time nonce.
    The approver signs the block, and the helper checks the signature.
*   **Approver key:** an approver's own Ed25519 key, a file with a passphrase or a hardware key, that signs plan blocks.
    Each target lists the approver keys it accepts.
*   **Saved state:** what the helper stores on the target before a step, so the step can be reversed.
*   **Lock-out guard:** the helper's scheduled automatic reverse for a step that can cut the tool's access.
*   **Record:** the append-only log of everything the tool intended and did.
*   **Fingerprint:** the SHA-256 value that links one record line to the next.
    Used for nothing else in this document.
*   **Range:** virtual machines with planted weaknesses, used to test the tool.
    They are targets of a test installation.

## The Problem

In 2026, open AI attack frameworks appeared in real intrusions.
Google's threat intelligence group documented one, ARTEX, in use by extortion and espionage operators from August 2026 ([Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)).
Reporting on another, Cairn, says such campaigns mostly succeed through weak credentials, authentication bypasses and old known flaws ([Help Net Security](https://www.helpnetsecurity.com/2026/11/23/cairn-ai-agents-autonomous-attacks/)).
The author has not checked these sources against primary reports.

For an organisation without a security team this leaves three gaps:

1.  **Weaknesses are reported faster than they are fixed.** Of about 530 serious open-source bugs Anthropic had disclosed by 2026-05-22, 75 were patched ([Anthropic](https://www.anthropic.com/research/glasswing-initial-update)).
    That figure is about open-source maintainers.
    The author assumes, without evidence, that small organisations are no faster.
2.  **Nobody is on watch when an attacker arrives.**
3.  **A report of "no problems" cannot be told apart from a check that did not run.** One vendor lists this among the failures of AI triage tools ([D3 Security](https://d3security.com/blog/ai-soc-when-its-wrong/)).

Seawall addresses gaps 1 and 3 for weaknesses in sixteen areas: the SSH server, accounts, the login stack, the firewall, packages, services, scheduled jobs, the permissions of system files, sudo, logging, the clock, the mounts of folders such as `/tmp`, kernel settings, kernel modules, the audit system, and the boot settings with the support of the distribution release.
It does not address gap 2.
## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| G1 Check | The tool reports weaknesses in sixteen areas on each target: the SSH server, accounts, the login stack, the firewall, packages, services, scheduled jobs, the permissions of system files, sudo, logging, the clock, the mounts of folders such as `/tmp`, kernel settings, kernel modules, the audit system, and the boot settings with the support of the distribution release. | Checks run through the helper's read-only mode. | Checks are made from inside the target. The tool does not test what is reachable from the internet. |
| G2 Fix and verify | A reversible fix is applied after approval, health-checked, reversed on failure, and re-tested on a timer. | Plans built from step types. The helper saves state and applies. | Package upgrades are reported, not applied. A health check sees only what it tests. |
| G3 Record | Every intended action is written before it starts, and every result is one of a fixed set of states. | Append-only record with chained fingerprints. | Edits are detectable only against a fingerprint the operator stored off the machine. |
| G4 Containment of the tool | A compromise of the tool's machine cannot run arbitrary commands on targets. | The tool's accounts on a target are allowed to run only the helper, which checks every parameter. | The attacker applies only plans that an approver signed, and can still deny service by reversing signed changes or holding them back. An approver who signs on the tool's machine lets the attacker get its own plans signed. With a key file, the attacker also gets the key. A flaw in the helper removes this limit. |
| G5 Tested on the real path | Every range test runs through the same components a real target uses. | Range machines are targets of a test installation. | The range is built by the author. |

**Design size:** one operator, up to 20 targets per installation.

## Non-Goals

*   No model call or attack agent today.
    Model drafting of check files is in [models_local_operation.md](models_local_operation.md) and is not built yet.
*   No testing from outside the organisation's network.
*   No login attempts with guessed or default passwords against a target.
*   No fix applied without approval.
*   No package upgrade applied by the tool.
*   No copy of a server today.
    [copies.md](copies.md) designs one for trying a fix first, and it is not built yet.
*   No managed service, console or hosting by the author.
*   No action on a target that is not in the scope file with a matching host key.

## What the tool claims

A closed finding means: a check that failed on this target now passes, at this time, with these recorded inputs.
It does not mean the target is secure.

## Open Questions

*   **Q2. Decisions accepted in bulk.** The entries marked "review" in the decisions table were proposed during two review rounds and accepted by the author without individual discussion.
    Round 2 found faults in several round 1 proposals, which were then removed.
    The author can reopen any of the remaining ones.
*   **Q3. Sources.** Two sources cited under Alternatives were reported by an independent reviewer and have not been opened by the author.

## Critical User Journeys (CUJs)

### CUJ 1: Install and first check

*   **Given**: An operator with one Linux machine for the tool.
    On each of three servers the operator has administrator access.
*   **When**: The operator runs `seawall init`.
    Follows `docs/install.md` on the tool's machine and `helper/install.md` on each server to create the accounts and install the helper and the sockets of its way in.
    Writes the scope file.
    Runs `seawall scope check` and then `seawall check`.
*   **Then**: The tool confirms each server's pinned host key and that the installed helper matches the expected checksum.
    It runs every check through the helper's read-only mode and prints each finding with its state.
    Nothing on the targets has changed.
    Every step is in the record.

### CUJ 2: Approve and apply a reversible fix

*   **Given**: A finding from a check of class reversible.
*   **When**: The operator runs `seawall fix plan <finding>` and an approver runs `seawall fix approve <plan>`, which signs the plan's block with the approver's key ([check_library.md](check_library.md), "Approver-signed plans").
    The command line takes the finding as its target, its check id and its argument: `seawall fix plan <target> <check> [<argument>]`.
*   **Then**: The plan command prints the fix card: what changes, why, with which rights, what can go wrong, how it is reversed, and what the health check does and does not test.
    The approve command shows the same fix card and asks: approve, decline, show the commands, or do nothing.
    Enter does nothing.
    After approval the helper saves the prior state on the target and applies the step.
    The tool runs the health check and the check again and records the outcome.
    If the health check fails, the tool has the helper reverse the step.
*   **Or**: The approver declines the plan, with `d` or with `seawall fix decline <plan>`, and can give a reason.
    The gateway ends the plan and writes a `decline` line with the person and the reason.
    The plan can never run, also not after a restart.
    The command then prints the commands with which a person makes the change by hand.
    Once a check no longer finds the weakness, its output says that Seawall did not make the change.

### CUJ 3: A fix that can cut the tool's access

*   **Given**: A plan whose step is marked reachability-affecting.
*   **When**: The plan is applied.
*   **Then**: The helper schedules its own reverse on the target before applying.
    The tool reconnects, runs the health check, and tells the helper to cancel the scheduled reverse.
    If the tool cannot reconnect within the delay stated in the plan, the target reverses the step without the tool.
    The record then holds an intent with outcome unknown until the tool next reaches the target and reads the helper's state.

### CUJ 4: A human-only finding

*   **Given**: A finding from the package check.
*   **When**: The operator runs `seawall fix plan <finding>`, with the finding given as its target, its check id and its argument.
*   **Then**: The tool prints the package, the installed version and the version that fixes it, and states that a person must upgrade it.
    No plan is created.
    The re-test timer reports the finding as closed once the version changes.
    A finding of a reversible check whose step type the helper does not perform yet goes the same way.

### CUJ 5: A weakness returns

*   **Given**: A closed finding.
*   **When**: The re-test timer runs and the check fails again.
*   **Then**: The result is written to the record and the timer's unit ends with an error, which appears in the system journal.
    `seawall status` lists it.
    Seawall sends no message to anyone.

### CUJ 6: Verify the record without the tool

*   **Given**: An exported record and the fingerprint the operator stored off the machine.
*   **When**: A reviewer runs `scripts/verify_chain.py`.
*   **Then**: The script reports whether any line was edited, removed or reordered, and whether the last fingerprint matches the stored one.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Supported systems | Linux servers reached over SSH | Author's preference |
| Distributions | Debian 13, Debian 12, Ubuntu 24.04 LTS and Ubuntu 22.04 LTS. One check, `boot-os-supported`, runs on every Debian and Ubuntu release and on RHEL, Rocky Linux and AlmaLinux 9 and 10. [check_library.md](check_library.md), "Decisions", names the other releases, with what runs on each | Review. Owner (other releases) |
| Language | Rust for the tool and for the helper, a static binary ([check_library.md](check_library.md), "The Rust helper"). The helper was first a POSIX shell script | Author's preference (Rust). Owner (Rust helper) |
| On each target | Two accounts for the SSH keys and two for services, the helper (a static Rust binary), sockets of systemd, a directory of saved states, temporary timers. No long-running program of Seawall: systemd holds the sockets and starts the helper for each call. | Review. Replaces the author's earlier "nothing installed" |
| Checks | The tool's own checks, in the area files of the check library, built from closed lists | Author |
| Record | Append-only text files | Author |
| Separation on the tool's machine | Two services under separate users | Author |
| Lock-out guard | Scheduled reverse on the target, inside the helper | Review |
| License | Apache-2.0 | Author |
| Test range | Virtual machines, used for testing only | Author (virtual machines). Review (testing only) |
| Page | The source of a page for the browser is in `web/`: SolidJS 2, bundled by esbuild, with no other package in the browser. The same source gives the same bytes in each folder and on each system. The built page is not in Git. `seawall web` serves it | Owner |
| Approval | An approver signs each plan's block with their own key, and the helper on the target applies only a plan that a key enrolled there signed ([check_library.md](check_library.md), "Approver-signed plans") | Owner |

### What the tool places on a target

| Item | Where | Purpose | Removed by |
| --- | --- | --- | --- |
| Account `seawall-read` | System account | Runs the helper in read-only mode | `seawall uninstall` prints the commands. The operator runs them |
| Account `seawall-write` | System account | Runs the helper to apply and reverse steps | Same |
| Accounts `seawall-check`, `seawall-files`, `seawall-read-ssh` and `seawall-read-firewall` | System accounts with no login shell, no password and no other group | Run the check service, the file reader, the SSH reader and the firewall reader ("The services of the reads" below) | Same |
| Account `seawall-fix-firewall` | The same kind of account | Runs the firewall fix and its undo ("The service of the firewall fix" below), and owns their table files, saved states and plan names | Same |
| Login folders | `/etc/seawall-target/login/seawall-read` and `/etc/seawall-target/login/seawall-write`, each with `.ssh`, owner root, group the account, mode 0750 | The home folders of the accounts. They hold the SSH key files, and the accounts cannot change them | Same |
| Key files | `.ssh/authorized_keys` in each login folder, owner root, group the account, mode 0640 | Hold the tool's read key and write key, with the options `restrict,command="set -f; exec /usr/local/sbin/seawall-helper ask $SSH_ORIGINAL_COMMAND"`, so that a key runs only the helper, with the rights of its account | Same |
| Helper | `/usr/local/sbin/seawall-helper`, owned by root | The only program of Seawall on a target. The accounts run it with their own rights. The service of the account fix runs it as root, the one of the SSH fix as root with one capability, the one of the firewall fix as `seawall-fix-firewall` with one capability, and the service of the checks as `seawall-check` | Same |
| Sockets | `seawall-check.socket`, `seawall-files.socket`, `seawall-read-ssh.socket`, `seawall-read-firewall.socket`, `seawall-check-root.socket`, `seawall-fix-ssh.socket`, `seawall-fix-account.socket`, `seawall-fix-firewall.socket`, `seawall-guard-ssh.socket` and `seawall-guard-firewall.socket` in `/etc/systemd/system/`, each with the template of its service. The socket files are in `/run/seawall-target/`, owner root, mode 0660. The last two have mode 0600, and the last one has the owner `seawall-fix-firewall` | Pass a call to the helper ("The way in" below). The group of a socket decides who can connect: `seawall-read` for the first one, `seawall-check` for the next four and `seawall-write` for the three of the fixes. Only root connects to the guard of the SSH fix. Only the firewall fix, its undo and root connect to the last one | Same |
| Firewall boot unit | `/etc/systemd/system/seawall-firewall.service` and the drop-ins `seawall.conf` and `00-seawall.conf` in `/etc/systemd/system/nftables.service.d/` | Load the tables of the confirmed firewall steps at boot, and keep them through each start, reload and stop of `nftables.service` ([check_library.md](check_library.md), "The firewall boot unit"). A table that does not load leaves `seawall-firewall.service` `failed`, and the journal names the table and the port. The helper refuses a firewall step on a target that lacks the unit or `seawall.conf` | Same. The operator writes `seawall-path.conf` in the same folder when the service loads another file, and uninstall removes it too |
| Table files | `/etc/seawall-target/nftables/seawall-<plan id>.nft` with the mark `seawall-<plan id>.mark`, owned by `seawall-fix-firewall`, mode 0644, written by the helper, and the lock file `/etc/seawall-target/.lock`, owner root, group `seawall-fix-firewall`, mode 0640 | The table of each confirmed firewall step | `seawall-helper reverse` removes each. Uninstall removes the rest |
| Root folder of the firewall fix | `/etc/seawall-target/root`, owned by root, mode 0755, empty but for the mount points of systemd | The services of the firewall fix and of its undo see only what their units bind there | The operator makes it with the table folder, the two lock files and the folders of the kind `firewall`. Uninstall removes it |
| Saved states | `/var/lib/seawall-target/`, with the lock file `.lock` of the write modes and the folders `ssh/`, `account/` and `firewall/`, each with the folder `signed/` of the nonces of its signed plans | Prior state for each applied step, in the folder of its kind | `seawall-helper reverse` removes each after it restores the state. Uninstall removes the rest |
| Names of the waiting plans | `/var/lib/seawall-pending/`, with the folders `ssh/`, `account/` and `firewall/`, mode 0755, and an empty file for each saved state | What the fact `pending` reads | `seawall-helper reverse` removes each after the saved state. Uninstall removes the rest |
| Approvers file | `/etc/seawall-target/approvers`, owned by root, mode 0644 | The approver keys whose signature a signed plan needs, and the optional line `hardware-keys-only` ([check_library.md](check_library.md), "Approver-signed plans") | The operator, who wrote it. Seawall never writes it |
| Timers | Transient systemd timers, started with `systemd-run`: `seawall-reverse-<plan id>.timer` for an account fix, `seawall-undo-ssh@<plan id>.timer` for an SSH fix and `seawall-undo-firewall@<plan id>.timer` for a firewall fix. The last two start the installed templates `seawall-undo-ssh@.service` and `seawall-undo-firewall@.service` | Lock-out guard | Unloaded when `confirm` stops them or when they fire |

The operator installs these with their own administrator access.
For the reads, `seawall-setup` (`crates/setup`) does it on the server, as root and at a terminal, in four parts.
Part 1 has `seawall-read`, `seawall-check`, the helper, the key file and the check service.
Part 2 has the file reader and the SSH reader, part 3 the firewall reader, and part 4 the root service of the reads.
Parts 2 to 4 need part 1, because only `seawall-check` can connect to their sockets.
The program names the rights of each part and asks for each one, and it changes nothing before the word `install`.
It can also print the commands that a part still needs, with the undo of the whole part, and both forms leave the same server.
On a server that has only such parts, a person replaces the helper with a section of [helper/install.md](../../helper/install.md) that adds no other part.
It reads a setup file with the name of the target and the public read key, which `seawall target setup` writes.
Its text has exactly three lines, `seawall-setup 1`, `target <name>` and `read_key ssh-ed25519 <base64>`, and every other text is refused.
The fact `parts` says which parts a target has.
Fixes in the program, its command to remove a part and its place in a release are not built yet.
The tool never installs or updates the helper.
`seawall scope check` compares the installed helper's checksum with the one shipped with the tool and refuses the target if they differ.

### The helper

The helper is the trust boundary.
It is a static Rust binary, built for `x86_64` and `aarch64` and checked against `helper/SHA256SUMS` ([check_library.md](check_library.md), "The Rust helper").
One recipe in `crates/protocol` describes what each step type changes and how the change is undone, and the helper carries out that recipe ([check_library.md](check_library.md), "The Rust helper").
It keeps the modes, arguments and exit codes of the shell script it replaced, adds exit 3 and the form `apply cancel` to `apply`, and adds `inspect batch`, `load-tables` and `load-ruleset`.
`ask` and `serve`, the two ends of "The way in" below, are not in this list.
`look` is not in it either.
The helper starts itself with this mode to follow the `Include` lines of the SSH server.
The mode prints its reason on standard output.
The helper has six modes:

*   `inspect <fact> [<argument>...]`: prints one fact from a fixed list on one line, except the facts with several lines.
    `parts`, `pending`, `approver_keys`, `sshd_match_keywords`, `listening_ports` and `seawall_tables` print one part, plan id, key, keyword, socket or table per line, or `none`.
    `sshd_option` prints one line for each value of the keyword, `active_units` one service per line, and `glob_meta` and `sshd_host_keys` one file per line, or `absent`.
    `pam_stack` prints one rule per line, `absent` or `none`.
    `accounts`, `groups`, `shells`, `root_path` and `shell_settings` print one account, group, shell, folder or setting per line, and only `shells` can be `none`.
    `sudo_defaults` and `sudo_rules` print one setting or one command of a rule per line, or `none`.
    `package_versions` prints one package per line, and `apt_sources` and `apt_sources_unsigned` one package source per line, or `none`.
    `scan` prints the lines of ten classes of files, each with a count and a checksum, then the left-out mounts with their count, and ends with `complete` or `incomplete <reason>`.
    `config_value` takes two argument words, a file id and a key.
    `approver_keys` prints `invalid <reason>` for an approvers file it refuses.
    Changes nothing: it writes no file, creates no temporary file and starts no long-running process.
*   `inspect batch`: reads a list of facts on standard input, one `<fact> [<argument words>]` per line, at most 512 lines and 64 KiB.
    It refuses the whole batch with exit 64 and one stderr line before it reads any fact, when the input cannot be read, is over 65,536 bytes, is not UTF-8, is empty or is over 512 lines, or when a line is not words separated by exactly one space (an empty line, a leading, trailing or doubled space, a tab or a carriage return), names the fact `batch`, or gives a known fact an argument that a single `inspect` refuses, except an unknown id.
    The checks run in that order, each line in input order, and the first that fails gives the reason.
    A line whose first word is no known fact is not refused: its entry gets status `64`, and the batch goes on.
    The same holds for an unknown id: argument words of `file_meta`, `glob_meta`, `config_value`, `pam_stack`, `kernel_cmdline`, `banner`, `apt_setting`, `audit_ruleset`, `audit_ruleset_persisted`, `mount` or `mount_persisted` in the form of an id that the helper's table does not hold.
    A fact's argument forms never change, and a new form needs a new fact name, so a previous helper that has `inspect batch` never refuses a whole batch for an argument that a later helper accepts.
    A helper from before `inspect batch` refuses the whole call with exit 64 and `seawall-helper: unknown fact`, and the caller then reads each fact with its own `inspect` call.
    The helper then reads the facts in order and prints, for each, a header line `#seawall <index> <status> <length>`, that many bytes and a line feed.
    The status is `0`, `1` or `64`, as for a single `inspect`, or `skipped` for an entry not started within 120 seconds of the checks, or within 400 seconds for a `scan` and what comes after it.
    The helper sends each entry before it starts the next one.
    The bytes are the value or the stderr line of a single `inspect`, without its line feed.
    It changes nothing, as `inspect` does.
    [check_library.md](check_library.md), "Batched reads", gives the reasons.
    A run of `check` reads each target with one `inspect batch` call.
    The gate of `scope_check`, `retest` and the fix flow read each fact with its own `inspect` call.
*   `apply <step type> <parameters> <plan id> [<guard delay>]`: checks the parameters against the rules for that step type, reads the signed plan on standard input and checks it, saves the prior state under the plan id, schedules the reverse if a guard delay is given, and performs the step.
    Empty standard input is refused with `signature_missing`, so no plan runs unsigned.
    A signed plan that fails a check is refused with exit 64 and the line `seawall-helper: refused: <reason>`, and the target's configuration stays unchanged.
    Most checks come right after the argument checks, before the helper creates the state folder or takes the lock.
    The last of these compares the checksum of the recipe that the helper is about to carry out with the signed one, and a difference is `recipe_mismatch`.
    Before that check, the helper reads the family of the system from `/etc/os-release`, because the recipe has the unit names of that family.
    The service of the firewall fix has no `/etc/os-release`, so there the helper reads `/usr/lib/os-release`, where the first one leads.
    When the family is not known, `apply` exits 1, the target is unchanged and the block stays unused.
    Two come later for every step type: the second `plan_expired` check, which reads the clock again, and `plan_replayed`.
    By then the helper has created the folders of the step's kind in `/var/lib/seawall-pending` and `/var/lib/seawall-target` if they were missing, and taken the lock on the `.lock` file.
    They come with the claim of the block's nonce, which is its first change under the lock, so a check that fails later leaves a used block and no copy of the block can run after it.
    Only two checks under the lock come before the claim and leave the block unused: the state folder of the kind is not on a read-only file system, and no folder of the names is lost.
    The helper uses their result only after the checks of the plan id: a saved state or a loaded timer exits 3, also when the nonce is used or the block has expired.
    For `firewall_restrict_port`, a third `plan_expired` check follows the wait of a run by hand for the second lock, and the block is used by then.
    The service of the firewall fix has both locks before it reads the block.
    The precondition of the step type, which can run `getent passwd` or `nft list tables`, comes last ([check_library.md](check_library.md), "Approver-signed plans", "The helper").
*   `apply cancel <step type> <parameters> <plan id> [<guard delay>]`: uses up a signed plan, so that no `apply` of it can run later.
    It reads the signed plan on standard input and makes the same checks as `apply`, except the comparison of the recipe, then claims its nonce.
    It needs neither lock, runs no program and changes no setting, saved state or timer.
    The services of the SSH fix and the firewall fix still wait for their locks before they read it, at most 60 seconds.
    The gateway asks for it after an `apply` that failed or gave no answer ("Processes on the tool's machine", `fix_approve`), and at its start ("Record", "Unfinished actions").
    It is a form of `apply`, not a mode of its own, so the socket of its step type takes it too.
*   `confirm <plan id>`: cancels the scheduled reverse.
    The saved state stays, so that a later `reverse` can restore it.
    For the firewall step, it first writes the table file that a boot loads, as the paragraphs on that step below say.
*   `reverse <plan id>`: restores the saved state for that plan and removes it.
*   `load-tables`: loads the table files of the confirmed firewall steps, with a few new tries when `nft` does not load one.
    It exits 1 when a table is not loaded, with one line that names each such table, its port and the reason.
    Only root runs it, through `seawall-firewall.service` and the drop-in `seawall.conf` of `nftables.service`.
    Both ends of the way in refuse it to the two accounts with `unknown mode`.
*   `load-ruleset <file>` and `load-ruleset none`: loads the operator's ruleset file, or `flush ruleset`, and the tables of the confirmed firewall steps as one transaction.
    `<file>` is an absolute path of at most 255 characters from `A-Z a-z 0-9 . _ / + @ : -`.
    A file that is not directly in `/etc` and has an `include` is not loaded, and the mode exits 1 ([check_library.md](check_library.md), "The firewall boot unit").
    Only root runs it, through the drop-in `00-seawall.conf` of `nftables.service`, and the way in refuses it as it refuses `load-tables`.

The undo timer of an SSH fix runs `undo ssh <plan id>`, and that of a firewall fix `undo firewall <plan id>`.
Each is the `reverse` of a plan of its kind with the limits of its unit.
The way in refuses it too.

**The way in.** An SSH key reaches the sockets of its account and nothing else, and Seawall installs no `sudo` rule.
The forced command runs `seawall-helper ask <words>` as the plain account.
`ask` checks the words, connects to one socket in `/run/seawall-target` and sends the words and the standard input.
systemd starts `seawall-helper serve <service>` for each connection, which checks everything again and runs the call.
The service of the account fix runs as root, the one of the SSH fix as root with fewer rights, the one of the firewall fix as `seawall-fix-firewall`, and the check service as `seawall-check`.

*   `inspect` goes to `check.sock`, and `apply` and `apply cancel` to the socket of the kind of their step.
    `confirm` and `reverse` go to the kind that has the name of the plan, and to `fix-account.sock` for a plan with no name, because only that service sees the saved states of every kind.
    Each fix service accepts these two words, but only the service of the account fix finds the plans of every kind.
    The other two answer `no applied step` for a plan of another kind.
*   `ask` answers `inspect helper_checksum` itself, because the executor reads it as `seawall-write`, which cannot open `check.sock`.
*   The service greets first.
    With no greeting, `ask` sends nothing and exits 1.
    After the request went out, an answer with no whole last frame gives exit 4.
    So the gateway takes a cut answer for `helper_failed` and the executor for `no_result`, never for a result.
*   The service runs a whole request to its end, also when the connection breaks.
    It runs nothing for a request that is not whole after 10 seconds or is over a limit.
    The service of the firewall fix waits only 5 seconds for a whole request.
*   systemd ends an instance after 5 minutes, and one of the check service after 440 seconds, and takes at most 16 calls at a time on `check.sock`, 64 on each of the four sockets behind it and 8 on each fix socket.
    systemd counts a call until its service has ended, so the inner sockets need more room than the 16 calls that can run.
    No number of connections closes a socket for good (`TriggerLimitIntervalSec=0`).
*   Each call leaves a `call` line and an `exit` line in the journal, with the uid and the words.
*   A call through `sudo` from one of the two accounts, the way in of an earlier version, is refused with exit 64.
    So a target where somebody replaced only the helper does not keep the old way to root.

The service of the account fix runs the whole helper as root, so its socket does not contain a fault in the helper.
The SSH fix and the account fix stay as strong as root.

**The service of the SSH fix.** The SSH fix decides who can log in, so it stays as strong as root.
Its unit holds a fault in the helper to the SSH fix.
It does not make a service harmless that somebody took over.

```text
seawall-write -> fix-ssh.sock -> seawall-fix-ssh@    root with CAP_BLOCK_SUSPEND only
                                   |-> guard-ssh.sock -> seawall-guard-ssh@   root, a short list of calls of systemd
seawall-undo-ssh@<plan id>.timer -> seawall-undo-ssh@<plan id>.service   the limits of the fix
```

*   Its capability and the folder that it can write are those of `Rights` in the recipe.
    It also writes the two folders of the kind `ssh`.
    A test compares the unit with the recipe, and fails with one right more.
*   It keeps the user id of root, unlike the firewall fix.
    `sshd -t` reads the private host keys, and the drop-in and its folder belong to root.
*   It keeps the root folder of the server, unlike the firewall fix.
    An `Include` line of the SSH server can name a file at any path.
    `sshd` skips a file that is not there without an error.
    So the unit hides single paths, and a secret or a socket at another path outside `/run` stays open.
*   Its mounts are private.
    systemd makes only the mounts read-only that are there when the service starts, and a later one takes writes in shared mounts.
    The service then cannot see a folder behind an automount that is not mounted at the start.
    `sshd` skips an `Include` file there without an error.
    Before Linux 6.19, a lookup there can still make the server mount the folder, and waits for that.
    In a fix service, `sshd -t` gets at most 25 seconds.
    The read of the setting gets the same time, with `sshd -T` and the files that the helper reads itself.
    In an undo, `sshd -t` gets at most 120 seconds.
    So a failed fix puts the earlier file back before systemd ends the service.
    It then reloads the SSH server, but only when `sshd -t` accepts the earlier file in its time.
    `apply` follows each `Include` line before any change, and stops at a place that the service cannot see.
    It also looks for a `HostKey` or `HostCertificate` behind such an automount, in the service and in a run by hand.
    So the refusal comes before the change, and there is nothing to take back.
    This look gets at most 15 seconds.
    An undo does not follow the lines, because it only puts the earlier file back.
    For the same reason, a mount that systemd did not make read-only stops a fix and not an undo.
    The undo writes that mount into its journal.
    A read of the SSH configuration can wait for a server on the network, and the kernel cannot always end that wait.
    So the helper makes these two reads in a process of its own, as it runs `sshd`.
    That process has no lock and no other file of the helper open.
    The lock is then free as soon as the helper ends, also when somebody kills it.
    The other process stays until the server answers or the folder is unmounted.
*   `CAP_BLOCK_SUSPEND` is a mark that lets the fix do nothing here.
    The kernel lets a process look into another one of the same user only when that one has no more capabilities.
    So a service of root without this mark cannot look into the fix.
    `/proc` holds only the process itself, so the fix cannot look into another service either.
*   The checks of the kernel for signals and for the order of processes look at the user id, which many services share.
    The filter of the unit refuses the calls that do only that, and those of shared memory and queues.
    Its first line, `SystemCallFilter=@known`, also refuses every call that the systemd of the server does not know.
    A call that only a newer kernel has is an example.
    A newer systemd can know more calls and then lets them through.
    So this line does not replace a look at the calls of a new release.
    It says nothing about the calls that systemd knows: the lines after it refuse those by name.
    `fcntl`, `ioctl`, `prlimit` and `prctl` reach another process with one of their arguments, and a filter of systemd cannot tell arguments apart.
    So the helper sets a second filter for these four and for `flock`, and the programs that it starts keep it.
    It allows by name the commands that `sshd`, the helper and the C libraries need.
    It refuses every other one, also one that a later kernel adds.
    When it cannot set the filter, or a call still works, the service stops with `sandbox_missing: <what>` before any change.
*   A process with this filter can take no lock.
    So the service takes the first lock, sets the filter and only then reads the request.
    A client controls nothing before that.
    A cancel and a refused request then wait for the lock too, at most 60 seconds.
    Without the lock, the service still sets the filter.
    A cancel then works, and every other call exits with the reason of the lock.
*   A client that sends nothing now holds the lock for at most 10 seconds, the time for a request.
    A run that has its whole request puts a sign on the lock file while it waits, a shared lock of `fcntl`.
    A service of the SSH fix that finds the sign gives the lock back and tries again within its 60 seconds.
    So such clients delay an undo by at most one of these waits.
    The queue of the kernel alone does not give this.
    A new client can take a free lock before the run that the kernel wakes.
    An undo always puts the sign and never gives the lock back, so two runs do not wait for each other.
    Only root and the firewall fix can open the lock file, and the filter of the firewall fix refuses a new sign.
*   The service cannot reach systemd.
    The guard is a service of its own, whose socket only root opens.
    It starts and stops the undo timer, stops the undo service, reads their state and reloads the SSH server.
*   The undo service has the sandbox lines of the fix, and a test compares the two files.
*   The operator makes the folders of the kind `ssh` at the install, because the service cannot make them.
*   [docs/threat-model.md](../threat-model.md) lists what stays.

**The service of the firewall fix.** The firewall fix can touch only what its recipe names.

```text
seawall-write -> fix-firewall.sock -> seawall-fix-firewall@    user seawall-fix-firewall, CAP_NET_ADMIN only, an almost empty root folder
                                        |-> guard-firewall.sock -> seawall-guard-firewall@   root, a short list of calls of systemd
seawall-undo-firewall@<plan id>.timer -> seawall-undo-firewall@<plan id>.service   the limits of the fix
```

*   Its capability and the folders that it can write are those of `Rights` in the recipe, with the two folders of the kind `firewall`.
    A test compares the unit with the recipe, and fails with one right more.
*   `RootDirectory=` is an empty folder, and the unit binds single paths into it.
    So a key or a socket at a path that nobody thought of is absent, whatever its name.
    Hiding the known paths in place of this leaves every new top folder open.
*   `/proc` holds only the process itself and the mounts of process 1.
    The filter of the unit has the lines of the SSH fix, with `@known` first.
    It refuses the calls that reach another process by its number, such as `process_vm_readv`.
    It also refuses the calls for kernel keys, because these keys need no file.
*   The helper sets the second filter of the SSH fix here too, and `nft` and `ss` keep it.
    A taken-over fix can then make no other process wait for a file of its choice.
*   A process with this filter can take no lock, so the service takes both locks before it reads the request.
    It holds both or none.
    With the first lock, it tries the second one once.
    When that one is busy or has a sign, the service gives the first lock back, waits 100 milliseconds and starts again, for at most 60 seconds in all.
    A loader can hold the second lock for about 2 minutes, and the undo of another fix must not wait for that behind a client that sent nothing.
    When the time ends, the service sets the filter without a lock, as that of the SSH fix does.
    The undo has no request, so it waits for each lock with no limit.
*   A client that sends nothing holds both locks for at most 5 seconds, the time for a request of this service.
    `load-ruleset` gives up after 10 seconds, and the stock command of `nftables.service` then opens the restricted ports for a moment.
    So `load-tables` and `load-ruleset` put a sign on the file of the second lock while they wait, and the service gives way to it.
    At most one such client goes before a load.
    5 seconds are enough for a request, because `ask` has its whole input before it connects.
*   The fix and its undo have an account of their own, `seawall-fix-firewall`, and the capability is ambient.
    With the user id of root, a forged message on the netlink channel of udev makes systemd start any installed unit, and no directive of the unit closes that channel alone.
    systemd and udev take the message only from the user id of root.
*   Three folders belong to this account: the table folder and the two folders of the kind `firewall`.
    Every folder above them belongs to root.
    What root makes in them, in an `apply` or a `confirm` by hand, gets the owner of the folder, so that the undo can read it.
*   The account can put anything into these folders, and root reads them.
    So nothing there changes the result of an SSH or account fix, or makes a process of root wait:
    *   Root gives `nft` only the text that the recipe writes.
        `TableText` in `crates/protocol` takes the port and the addresses out of the file, writes the table again and compares every byte.
        When a later version changes the text, it also accepts the earlier one.
    *   A saved state of the kind `firewall` never counts beside one of another kind.
    *   `confirm` counts a saved state of this kind only with the block that an approver signed for this plan id and this step.
        `apply` keeps that block in the file `block`.
        So a false saved state does not make the late `confirm` of another fix succeed.
    *   Root opens each file without waiting, takes regular files only, and follows no link.
    *   A file, a listing, a removal and the number of the table files each have a limit.
*   The service cannot reach systemd.
    The guard is a service of its own, whose socket only this account and root open.
    It takes a plan id and a delay and never the name of a unit: it starts and stops the timer, stops the undo service, and reads whether one of the two is loaded.
    It also reads whether the boot unit is enabled and which drop-ins `nftables.service` has, because the step needs both.
*   The runner waits at most 30 seconds for the guard, and systemd ends the guard after 25.
    So a slow guard has normally ended before the runner gives up.
    A timer that still starts later finds no saved state and changes nothing.
    With no answer about the timer, `apply` changes nothing.
*   The undo service has the sandbox lines of the fix, and a test compares the two files.
    It has no limit of time, because nothing starts it again.
*   Its mounts are private, as those of the SSH fix.
    So a mount that the server makes while the service runs does not arrive in it.
    An automount below a folder of the unit is not started, so neither the fix nor the undo waits for it.
    When a folder that the unit binds is itself an automount, systemd mounts it before the helper runs, and no code of the helper can prevent that.
*   The service cannot make the folders above its own.
    So the operator makes the table folder, the two folders of the kind and the two lock files at the install.
*   The fix and the undo compare their rights with those of the unit first, with the names in `/`, `/proc` and `/run`, and a difference gives `sandbox_missing: <what>`.
*   `CAP_NET_ADMIN` also covers the addresses, the routes and the keys of WireGuard.
    The service shares the network, so an abstract socket of root stays in reach.
    The service holds the two locks while it runs, at most 5 minutes for a fix, and no other fix is confirmed or undone in that time.
    `confirm`, `reverse` and the fact `nonce` do not name the kind of the plan.
    A name in the folder of the firewall names sends the late `confirm` of an SSH or account fix that the timer has undone to this service.
    When the process that answers this call is taken over itself, the answer can be false.
    Only a `confirm` that names its kind can close that.
    [docs/threat-model.md](../threat-model.md) lists what stays.

**The services of the reads.** The part that parses the files of a target has no right of root.

```text
seawall-read -> check.sock -> seawall-check@       user seawall-check, no capability, the parsers
                                |-> files.sock         -> seawall-files@          user seawall-files, CAP_DAC_READ_SEARCH only
                                |-> read-ssh.sock      -> seawall-read-ssh@       user seawall-read-ssh, CAP_DAC_READ_SEARCH only
                                |-> read-firewall.sock -> seawall-read-firewall@  user seawall-read-firewall, CAP_NET_ADMIN only
                                |-> check-root.sock    -> seawall-check-root@     root, a short list of facts
```

*   The check service reads each path as the plain account first.
    When the kernel denies it, the service asks the file reader, and only for a path or a folder of a closed list in `crates/protocol/src/tables.rs`.
    The list has the names of the target's own family of distributions.
    For a link, it asks for the path that the link leads to, because the file reader follows none.
    A closed path that the list does not have makes the fact unreadable, and never looks like a file that is missing or sets nothing.
*   The file reader takes one path or one id of a fixed folder.
    It opens the path with no link on it, takes regular files only, and copies the bytes, or the names, types, modes and owners in the folder.
    It gives `/etc/shadow` with the kind of each password in the place of its hash.
    It starts no program and writes no file.
*   Its unit hides `/home`, the `.ssh` folder of root, `/etc/ssh`, `opasswd`, `/etc/gshadow`, the state folder and `/run`, and refuses the system calls that open a file by its handle.
    A hidden path has mode 0, which the file reader refuses.
*   The SSH reader runs `sshd -T`, copies `sshd_config` or one `.conf` file of `/etc/ssh/sshd_config.d`, or lists that folder.
    These three words are its whole input, and no word of a request becomes an argument of `sshd`.
    Its unit hides only what `sshd` never needs, such as `/etc/shadow`, the sudo files and the state folder.
    An `Include` can name a file in any folder, and `sshd` skips a missing one without an error, so a hidden folder can give a wrong value.
    The service keeps the network, because a `ListenAddress` can hold a host name.
    So a flaw there can show nearly every file, also the private host keys, and send it.
*   The firewall reader runs `nft list ruleset`, as text or as JSON, and takes no other input.
    The kernel shows the rules only to a process with `CAP_NET_ADMIN`, and with this right a flaw can also delete the whole firewall.
    The right covers the network addresses, the interfaces, the routes and the settings of WireGuard with its private keys too.
    No directive of the unit can take these away, because all of them use `AF_NETLINK` as `nft` does, and `RestrictAddressFamilies=` cannot tell their protocols apart.
    So the install steps give this service a command block of its own.
    Without it, the facts that read the rules give an error and never "no rules".
*   Both program readers hand over how the program ended, its standard error and its output, and the check service parses them.
    The standard error of `sshd` stays out, because it can name the content of a file.
*   The check service names the unit of a port itself, with `ss --cgroup`, which needs no right.
    `ss` calls `name_to_handle_at` for that, so only the filter of this service leaves that call open.
    `open_by_handle_at`, which opens a file by its handle, stays refused in every service here but the one that runs as root.
*   Each reader has an account of its own.
    With one account for two services, a reader can open the paths that its unit hides through `/proc/<pid>/root` of the other service.
*   The unit of the check service has no `PrivateTmp=`, `PrivateDevices=`, `ProtectKernelModules=` or `ProtectKernelLogs=`.
    Each of them replaces or hides a part of the file system, and a home folder or a folder of `PATH` there then reads as `absent`.
    The service refuses `/run/credentials` and `/run/systemd/incoming`, which systemd changes in every service.
*   The check service keeps the network, because `getent passwd` can ask a directory of accounts there.
    Without it, an account that exists can read as `absent`.
*   Twelve reads come from a service that runs as root: `nonce`, `pending`, `approver_keys`, `sysctl`, `kmod`, `apparmor`, `apt_setting`, `grub_password`, `mount`, `audit_status`, `audit_ruleset` and `glob_meta journal_files`.
    A closed approvers file is valid, but a read without rights calls it invalid.
    systemd closes the folder of a volatile journal in `/run`, which the file reader does not see.
    It takes one fact at a time.
    `modprobe` and `apt-config` leave out a file that they cannot read, and give no error.
    So the check service never tries these facts itself.
    The kernel compares the user id for a closed file in `/proc/sys`, so `CAP_DAC_READ_SEARCH` does not open it.
    `grub.cfg` can hold a password hash, which must not reach the check service.
    The kernel answers `auditctl` only for root.
    The unit of the check service mounts most folders read-only, so `mount` there gives other options than the target has.
*   The check service and the three readers compare their rights with those of their units before they read a request: the user ids, the groups, the capabilities, `NoNewPrivs`, the filter of system calls and, for the file reader and the firewall reader, the names in `/run`.
    The firewall reader needs this check most: without its right, `nft` of Ubuntu 20.04 prints no rules and exits 0.
    They also look for a mount that a later one of the server can reach.
    A difference gives `sandbox_missing: <what>` and exit 1.
*   The mounts of the check service and of the three readers are private, so a later mount of the server does not arrive.
    These four services do not look for a mount that takes writes, as the SSH fix does.
    `ProtectSystem=strict` leaves `/root`, `/dev` and `/run/user` as they are, and the file reader hides `/home`.
    So that look stops them on a normal server.
*   A look at a path behind an automount that is not mounted starts the mount and waits for it before Linux 6.19.
    A later kernel gives "permission denied" in a private mount namespace, and that reads as a closed folder.
    So the helper refuses such a path before it asks the kernel, in every service and as root.
    The error is neither "missing" nor "denied": no fact takes it as an absent value, and the check service asks no reader.
    `accounts` is the exception, because one home folder must not end the read of every other account: its line has `not-mounted`.
*   `sshd -T` skips an `Include` file that it cannot open, and still exits 0.
    So the SSH reader, and the helper as root, first follow every `Include`, `HostKey` and `HostCertificate` line.
    With no `HostKey` line, they follow the default host keys, because each can be a link.
    When one goes behind such an automount, `sshd -T` does not run.
    The unit of the SSH reader hides `/boot` and other places, so an `Include` that goes to one has the same result in that service.
    A test compares the list in the helper with the unit.
    A host key there does not stop `sshd -T`, because `sshd` fails when it can load none.
    The reason of the fact then names each hidden host key.
    The unit names the folder and no file in it.
    To hide a file there, systemd starts an automount at `/boot` and waits for the mount.
    When the look cannot follow every line, one such automount outside `/proc` and `/sys` is enough.
    In the service of the SSH reader, `sshd -T` then never runs, because a line can go to a hidden place.
*   An inner call uses the frames of the way in.
    An answer with no last frame makes the fact unreadable.
    A call that reads a file or a folder gets at most 10 seconds, and every inner call ends 120 seconds after the start, or after 400 seconds for a `scan` and the facts after it.
    So an `sshd` or an `nft` that hangs can use up that time: its fact is then unreadable, and the facts after it are skipped, except the `scan`.
    An answer has at most 4 MiB, and one of the firewall reader at most 64 MiB.
*   `seawall-helper inspect` as root uses none of these services.
    The range case `check-service` compares its values with those of the check service, and runs an attack program in each service, also in those of the SSH fix and the firewall fix, against the table of [docs/threat-model.md](../threat-model.md).

The command forms of `apply`, one for each step type, each a fixed number of words:

*   `apply ssh_disable_password_login <plan id> [<guard delay>]`
*   `apply account_lock <name> <plan id> [<guard delay>]`
*   `apply firewall_restrict_port <port> <allowed addresses> <plan id> [<guard delay>]`

The words after `apply cancel` are those of the same forms.

Parameter rules: a port is a decimal from 1 to 65535 with no leading zero.
The allowed addresses are 1 to 16 entries separated by commas.
Each entry is an IPv4 or IPv6 address with an optional prefix length, in standard form: decimal octets with no leading zero, lower-case IPv6 groups with no leading zero and at most one `::`, and no IPv4 tail.
A prefix length of 0 is refused, and so is an entry with host bits set past its prefix.
An account name must appear in the helper's closed account list ("Closed lists") and must not be the two seawall accounts or root.
The helper runs on the target and cannot read the check library, so the list lives in the helper, whose checksum the tool pins.
A guard delay is a number of seconds from 30 to 3600 with no leading zero.
Anything else is refused.

The account-list and not-root rules apply to the step parameters of `apply`.
`inspect` checks the form of its argument only: an account name matches `^[a-z_][a-z0-9_-]{0,31}$`, a port is a decimal from 1 to 65535 with no leading zero, a package name matches `^[a-z0-9][a-z0-9+.-]+$`, and a unit name matches `^[A-Za-z0-9@._:-]{1,128}\.(service|socket|timer|mount|path|target)$` with no `@` right before the suffix, because a template with no instance, such as `getty@.service`, has no state.
The helper checks every argument before it runs any command.

Exit codes:

*   0: the mode succeeded.
    For `inspect`, the fact is on stdout.
*   1: for `inspect`, the helper cannot read the fact: a command failed or printed an unexpected form.
    The helper never prints a guessed value.
    For `apply`, `confirm` and `reverse`, the mode failed and the target is as before: nothing changed, or the helper restored the saved state.
    One exception is a `confirm` that does not accept the signed block of a firewall fix: it changed nothing, but the step can still be there, also after a failed `reverse`.
    One line on stderr gives the reason.
*   2: for `apply`, `confirm` and `reverse`, the mode failed and the target can be changed.
    The saved state stays for a later `reverse`.
    One line on stderr gives the reason.
*   3: for `apply` only, another run of the helper holds the plan id or its nonce: the plan id has a saved state or a loaded timer, or this run did not get its locks and another run had claimed the nonce of the plan's signed block.
    This run changed nothing, but the other run can change the target, such as a copy of the same signed block that a compromised executor sent.
    One line on stderr gives the reason.
*   4: from `ask` only, the request was sent and the answer is cut, so the result is unknown.
    One line on stderr gives the reason.
*   64: the helper refused the input: no mode, an unknown mode, an unknown fact, a wrong number of arguments or an argument that breaks its rule, a batch that breaks a rule of its input, or a signed plan that fails a check.
    One line on stderr gives the reason.
    An argument refusal comes before the helper runs any command.
    A signed plan that fails a check leaves the target's configuration unchanged.
    The later `plan_expired` checks and `plan_replayed` come after the helper created `/var/lib/seawall-pending` and `/var/lib/seawall-target`, the folder of the kind in each and the `.lock` file if they were missing, took the lock and ran `systemctl show` for the loaded-timer check, as the `apply` bullet says.
    `apply cancel` exits 0, 1 or 64, never 2 or 3.
    It exits 64 with `plan_replayed` for a used nonce, and 1 when it cannot create the nonce file or write it to the disk.

A plan id matches `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, so it never starts with `-` or a digit.
A guard delay is all digits, so it never passes as a plan id: `apply ssh_disable_password_login 300` is refused with exit 64.
The saved state of a plan is the directory `/var/lib/seawall-target/<kind>/<plan id>`, and its scheduled reverse is a systemd timer: `seawall-reverse-<plan id>.timer` for the kind `account`, `seawall-undo-ssh@<plan id>.timer` for the kind `ssh`, and `seawall-undo-firewall@<plan id>.timer` for the kind `firewall`.
`<kind>` is `ssh` for `ssh_disable_password_login`, `account` for `account_lock` and `firewall` for `firewall_restrict_port`.
Each kind also has its own folder `signed/` of nonces, and no step touches the folders of another kind.
So a fault in the code of one kind cannot change what another kind puts back.
The split alone does not limit a helper that somebody took over.
The units of the SSH fix and the firewall fix do ("The service of the SSH fix", "The service of the firewall fix"), and the SSH fix and the account fix stay as strong as root.
`confirm` and `reverse` find a plan by its id alone, so `apply` exits 3 for a plan id that has a saved state in another kind.
The services of the SSH fix and the firewall fix do not see the saved states of the other kinds, so they look at their names.
`apply` of an SSH or account fix does not look at the kind `firewall`, whose folders belong to another account.
`confirm` and `reverse` get no kind and look in each folder.
They refuse a saved state whose step has another kind than its folder, with exit 2.
Beside a saved state of the kind `ssh` or `account`, one of the kind `firewall` with the same plan id does not count, and it stays.
Alone, it counts for `confirm` only when its file `block` passes the checks of a signed plan, without the clock and the guard delay.
Otherwise `confirm` exits 1 with `no applied step for <plan id>` and the reason, and changes nothing.
So `confirm` of a firewall fix fails after a person removed the approver's key from the target, added the line `hardware-keys-only` for a plan that a key file signed, or made new host keys.
A timer that is loaded then undoes the fix.
After an earlier `confirm` that was cut off behind the stop of the timer, only `reverse` does.
The reason says when systemd shows no loaded timer, and when the plan has the marker `reverse-failed`.
The exit code stays 1 with that marker, because the account of the firewall fix can make it up.
`reverse` and `undo` need no block, because a revoked key must not stop an undo.
Only a fault or a person can put one plan id in the other two kinds.
`confirm` then exits 2 and leaves the timer armed, and `reverse` handles each kind on its own and gives every reason.
Its exit code is then the highest one, and 2 when it reversed one kind and failed in another, because the target is no longer as before.

The folder `/var/lib/seawall-pending/<kind>/` holds an empty file for each saved state, with the plan id as its name.
The fact `pending` merges these names with the timers, so it needs no access to the saved states.
The folders have mode 0755 and hold no secret, because the timers show the plan ids to every account.
`apply` puts the name on the disk before the saved state gets its place, and `reverse` removes the name after the saved state.
So a run that is cut off can leave a name with no saved state, and never a saved state with no name.
Such a name only keeps the plan open: `reverse` clears it and still exits 1 with `no applied step for <plan id>`, and an `apply` of the plan id accepts it.

The target never says that nothing is applied while a change can still be applied.
A missing folder can mean a file system that is not mounted, so no mode takes it as a proof that a saved state is gone:

*   `apply` and `apply cancel` make the folder of the names of a kind, and put it on the disk, before the state folder of that kind.
    For the kinds `ssh` and `firewall`, the operator makes both at the install, in the same order.
    So a target that never had an account plan has neither folder of that kind, and one folder without the other is a fault or a cut-off first run.
*   `reverse` clears a name only when the state folder of its kind exists and holds no saved state of the plan.
    Else it keeps the name, creates nothing and exits 1, and the reason names the missing folder.
*   `apply` and `apply cancel` exit 1 with the block unused when any kind has names and no state folder.
    With a new state folder there, a later `reverse` clears a name whose saved state is only hidden.
*   `apply` exits 1 with the block unused when any kind has a saved state and no folder of the names.
    A new folder of that kind leaves out that saved state.
    A new folder of another kind can be below a missing mount, and its names are hidden once the mount is back.
    `apply cancel` writes no name, so it exits 1 there only when the state folder of its own kind is missing too, because it then has to make both folders.
*   `pending` exits 1 when the folder of the names is missing and the state folder of its kind exists.

`confirm` creates and clears nothing.
The saved state of `account_lock` holds the `passwd -S` letter and the prior expiry date of the account, and the reverse restores both exactly, "never" included.

`apply`, `confirm` and `reverse` take an exclusive lock on `/var/lib/seawall-target/.lock`, one lock for every kind, so that a reverse started by the timer never runs at the same time as a `confirm` or a manual `reverse`.
For `firewall_restrict_port`, they then take a second lock, `/etc/seawall-target/.lock`, before they look at a table file.
`load-tables` and `load-ruleset` take only the second one, because `/var` can be missing at boot, so neither runs at the same time as a change of a table file.
No run takes the first lock while it holds the second.
The second lock is a file and not the folder, because every user can lock a folder that they can open.
Both lock files belong to root and have mode 0640 with the group `seawall-fix-firewall`, so only root and the firewall fix can open them.
The helper opens both lock files for reading, which is enough for an exclusive `flock` except on NFS, where each write mode exits 1 with `cannot take the lock <path>`.
An open for reading also works on a read-only file system, so the helper asks `fstatvfs` about the folder that it must change.
When the folder of the kind is read-only, `apply`, `confirm` and `reverse` exit 1 before they touch the timer, the marker or the target, the run of the timer included.
A read-only folder of the second lock counts as a lock file that cannot be opened.
With only `/etc` read-only, `reverse` tries the undo and exits 2 for each part that fails.
A reverse that the timer started waits for the lock with no time limit, because nothing retries it.
For an SSH or firewall plan, that run has the mode `undo`.
For an account plan, the helper tells it by its control group: a line of `/proc/self/cgroup` ends in `:/system.slice/seawall-reverse-<plan id>.service`, with the plan id of the reverse itself.
A reverse over SSH runs in an instance of a fix service, whose name starts with `seawall-fix-`.
When no line matches, the helper also counts a run whose PID is the `MainPID` of `seawall-reverse-<plan id>.service` as the timer's run, because the timer runs the helper as the main process of the service.
`load-tables` waits at most 5 minutes, because a port can be open until the load, but `nftables.service` waits for it.
At a stop of that service, the drop-in ends the wait after 40 seconds.
After a load that failed, the drop-in restarts the boot unit, which waits and loads once more.
`load-ruleset` waits at most 10 seconds, because the stock command of the service runs when it gives up.
Every other run waits at most 60 seconds, for both locks together, and then exits.
The services of the SSH fix and the firewall fix take their locks before they read the request ("The service of the SSH fix", "The service of the firewall fix").
A lock is per target, so the run that holds it can belong to another plan.
An `apply` that does not get the first lock, because that wait ended or the lock file cannot be opened, claims the nonce of its signed block without the lock.
It exits 1 when the claim succeeds, so a later copy of the block gets `plan_replayed`.
It exits 3 when another run claimed the nonce first.
In the service of the firewall fix, the same holds when the wait for the second lock ends.
An `apply` by hand that waits for the second lock still holds the first one, and it has claimed the nonce.
When that wait ends, it exits 1 and never claims again.
When that lock file cannot be opened, an `apply` by hand and one in the service exit 1 after the claim.
After that wait, it reads the clock again and refuses a block whose `not-after` has passed with `plan_expired`.
`apply cancel` needs neither lock: its claim changes nothing on the target, and only one claim of a nonce can succeed.
`confirm` and `reverse` exit 1.
`confirm` takes its locks first, so a `confirm` that gets the lock after a waiting reverse of the timer exits 1, because the reverse ran.
`apply` works in this order: it checks the input, takes the first lock, makes the two checks that leave the block unused, claims the nonce, refuses a plan id that has a saved state or a loaded timer with exit 3, takes the second lock for a `firewall_restrict_port` by hand, checks the precondition of the step type, and writes the prior state into a temporary directory in the folder of the kind.
It syncs each file and the directory, writes and syncs the name for `pending`, and then renames the directory to the plan id.
It syncs the folder of the kind, the state folder and its parent after the rename, so a power loss after the first change leaves a whole saved state.
When a sync fails, `apply` exits 1 and nothing is changed.
With a guard delay, it then schedules the reverse of an account step with `systemd-run --unit=seawall-reverse-<plan id> --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect`, which runs `seawall-helper reverse <plan id>`.
For an SSH or firewall step, the guard runs `systemd-run` with the unit `seawall-undo-ssh@<plan id>.service` or `seawall-undo-firewall@<plan id>.service` and no command, because the template has it.
When `systemd-run` fails, the step does not run, and `apply` stops the timer and the service of the plan id, which `systemd-run` can have created before it failed, so that they do not block a retry.
Last, `apply` performs the step and checks that it took effect.
A step that did not take effect is restored.
`RemainAfterElapse=no` and `--collect` unload both units once the reverse ran, also when it failed, and the journal keeps its output.
`confirm` stops the timer and its service, which also ends a reverse that the timer started and that still waits for the lock.
A manual `reverse` stops them too, after it restored the state and before it frees the lock, so that a waiting reverse of the timer never acts on a later `apply` of the same plan id.
A run that is cut before the stop, or whose restore fails, leaves the timer of its plan, which restores the state again.
When `reverse` cannot stop one of the units, it exits 2, and its reason says that the state is restored.
The timer's own run stops only the timer, because a stop of its service ends the run itself.

`reverse` syncs what it restored before it removes the saved state, and it removes the whole saved state with one rename.
It syncs that rename before it removes the name for `pending`.
When that sync or the removal of the name fails, the saved state goes back to its place and `reverse` exits 2.
After a failed `apply`, the saved state goes all the same, and the name stays until a `reverse` clears it.
So a power loss during a `reverse` leaves either the restored state on the disk or a saved state for a second `reverse`.
A sync that fails never stops the undo.
`reverse` first restores the prior state and reloads sshd, then exits 2 and keeps the saved state.
The restore of a failed step does the same.

A reverse that exits 2, and an `apply` that exits 2 because the restore of a failed step failed, leave the marker file `reverse-failed` in the saved state.
The write of the marker is best-effort, so its absence does not prove that no reverse failed.
`confirm` exits 2 on a plan whose saved state holds the marker, or 1 when it does not accept the signed block of a firewall fix, and it leaves the units as they are, so a timer that is still loaded still runs its reverse.
A later `reverse` that succeeds removes the saved state with the marker.

After the firewall step, `apply` reads `listening <port>` and accepts `non-local firewall=restricted` or `non-local firewall=blocked`, because both mean that no address outside the list can open a connection to the port.
`blocked` is the result when the list holds no entry of any family that the listener serves, such as an IPv6-only list on a port that listens only on `0.0.0.0`.
A list whose entries together hold every address, such as `0.0.0.0/1,128.0.0.0/1`, restricts nothing: the fact is `non-local firewall=allowed`, so `apply` restores the prior state and exits 1.
The firewall step adds the nftables table `inet seawall-<plan id>` to the running ruleset.
What makes it last over a reboot is its table file, `/etc/seawall-target/nftables/seawall-<plan id>.nft`, which `seawall-firewall.service` loads at boot, before the network starts.
Its mark, `seawall-<plan id>.mark` in the same folder, says that the plan is confirmed, and only then the table loads.
With a guard delay, `confirm` writes both, and without one, `apply` writes them after its checks.

*   `apply` refuses the step with exit 1, before any change but with the nonce used, when `systemctl is-enabled seawall-firewall.service` does not print `enabled`, when `systemctl show -p DropInPaths --value nftables.service` does not list `/etc/systemd/system/nftables.service.d/seawall.conf`, when the table folder is a link, not a folder, not owned by `seawall-fix-firewall` or writable by its group or others, when the table file or its mark exists already, or when the helper or the table folder is on a mount of its own, which the boot unit does not wait for.
*   After these checks, `apply` makes the table folder when it is missing, before the saved state and the timer.
    The service of the fix cannot make it, so there the folder comes from the install.
    When the folder is missing there, `apply` exits 1 with nothing saved or changed.
    So each saved state that this helper makes has a table folder, and a `reverse` that finds none knows that somebody moved it.
    An earlier helper left the folder to `confirm`, so a `reverse` of its unconfirmed step can find none and fails in the same way.
*   `confirm` of the step exits 1 when the table is not loaded, such as after a reboot inside the guard delay.
    Else it checks the unit, the drop-in and the mounts as `apply` does, writes the file, writes the mark `stopping-timer`, stops the timer, writes the mark `confirmed`, then stops the service, in this order.
    When one of these fails, it exits 2 with no `reverse-failed` marker.
    After a failed stop of the service, the file stays: the timer is gone, so a step without the file neither lasts nor reverses itself.
    A reverse of the timer that already waits still removes both.
    When `confirmed` cannot be written, `confirm` still stops the service, the file stays too, and `confirm` must be sent again.
*   The mark holds one word.
    `confirmed` belongs to a confirmed plan: no failed `confirm` removes its file, and a file with another text is replaced.
    With no mark, no `confirm` came to the stop of the timer, also when a reboot ended the timer, so a `confirm` that fails takes the file back and exits 2, also when the table is not loaded.
    With `stopping-timer`, the timer decides: file and mark are taken back when `systemctl show -p LoadState` prints `loaded`.
    Else both stay, because the step can have no guard left.
    A timer that still runs then removes both in its reverse.
    A mark with another text, or one that cannot be read, counts the same for `confirm`.
    `load-tables` and `load-ruleset` load a table whose mark is `confirmed` or `stopping-timer`.
    They leave the table out when the mark is missing, has another text, is a link, can be written by another account than root or cannot be read.
    The mark is beside the file and not in the saved state, because `/var` can be mounted after the network starts, or not at all.
    A target whose saved state is gone keeps its confirmed rules, and `reverse` exits 1 there.
    When a file cannot be removed, or the table folder does not open as a real folder, the reason names the file or the folder, and a later `confirm` or `reverse` clears both.
*   `reverse` removes the mark, then the file, with a sync of the folder after each, then deletes the table.
    A missing file or table counts as removed.
    Another program that changes the rules can make the delete fail, so `reverse` and the restore of `apply` delete the table again until it is gone, at most 10 times with 200 ms between two tries.
    These tries share the 5 seconds that the new tries of one helper call have ([check_library.md](check_library.md), "Firewall values").
    When the table stays, the mode exits 2, and the reason says that Seawall's rules are still loaded and gives the `reverse` command that removes them.
    A table folder that is missing, is a link or is not a folder does not count as removed: the files can come back with the folder and load again.
    When the mark or the file cannot be removed, also for a missing folder, `reverse` still deletes the table, because the timer runs it only once and a locked-out client needs the port open.
    It then exits 2 with the marker `reverse-failed` and names what is left.
    No load brings the table back when only one of the two is left.
    When both are left, a later load does, until a `reverse` removes them.
*   A `flush ruleset` by hand removes the table until the next restart of the unit or the next reboot, and the re-test then finds the open port again.
    The check `firewall-seawall-tables-loaded` finds the missing table in this case and after a `reverse` that failed to remove the file, also when only the mark is gone.
    A restart of the unit is right only in the first case, so the advice asks for two signs of it: no `reverse-failed`, and a last `intent` or `outcome` line of the plan with action `apply` and state `applied`.
*   Before `confirm` writes the file, it syncs the table folder and its parent in every run, also when the folder exists, because the run that created it can have ended before its own sync.
    When a sync fails, `confirm` exits 2, writes no file and leaves the timer running.
*   A power loss after `confirm` wrote the file and before the mark holds `stopping-timer` leaves a table that does not come back at boot.
    A power loss after that and before the stop of the timer leaves a table that comes back with no successful `confirm`.
    The health checks had passed by then, and `reverse` removes it.
    The other order leaves a running rule with neither a timer nor a file, so this one is accepted.

A table with no file does not survive a reboot.
A transient timer does not survive a reboot either: after a reboot inside the guard delay, the saved state stays and `pending` lists the plan id.

A reverse restores a state in which the tool was connected, so a reverse does not use the guard.

### Closed lists

These are the lists of the tool today.
They live in `crates/protocol`, and [check_library.md](check_library.md) extends them.

*   **Facts (inspect),** with the exact values that the helper prints: `ssh_password_login` (`enabled` or `disabled`, and `enabled` when `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` with `UsePAM yes`, holds globally or in a `Match` block).
    `account_state <name>` (`absent`, `locked` or `unlocked`.
    `locked` means password-locked and expired, and any other state of an existing account is `unlocked`).
    `listening <port>` (`not-listening`, `local-only`, `non-local firewall=allowed`, `non-local firewall=restricted` or `non-local firewall=blocked`, for TCP).
    `allowed` means that the rules together can let every source address open a new connection to the port, `restricted` that they cannot let in every one, and `blocked` that they let in none.
    The value is never more closed than the kernel is for a new connection, and it is more open where the helper cannot know what a rule does.
    One exception is a connection that a conntrack helper expects, such as the data connection of FTP: an accept of the state `related` lets it in, and the fact does not count that accept.
    "Firewall values" of [check_library.md](check_library.md) says how the rules are read and which of them the helper cannot know.
    `package_version <name>` (the installed version or `not-installed`.
    The `dpkg` states `installed`, `triggers-pending`, `triggers-awaited`, `half-configured` and `unpacked` have the package's files on disk and count as installed.
    `not-installed` and `config-files` do not.
    Any other state, such as `half-installed`, exits 1).
    `helper_checksum` (64 hex digits of SHA-256).
    `parts` (one line `<part> <installed, partly or absent>` for each of `checks`, `read-files`, `read-firewall`, `read-as-root`, `fix-ssh`, `fix-account` and `fix-firewall`.
    A part is `installed` when the two unit files and the start link of each of its sockets are there, and `absent` when none of them is).
    `pending` (the plan ids with a scheduled reverse or a name in `/var/lib/seawall-pending/<kind>/`, one per line and sorted, or `none`).
    Each saved state has such a name, and a run that was cut off can leave the name of a plan with neither a saved state nor a timer.
    When a folder of the names cannot be read or is not a folder, `pending` exits 1 and never prints `none`, because the gateway takes a plan that is not listed as one with no saved state.
    A missing folder gives no name when the state folder of its kind is missing too.
    When that state folder exists, `pending` exits 1.
    It asks only whether the folder exists, and never reads what it holds.
    `os_release` (`<id> <version>`, the values of `ID` and `VERSION_ID` in `/etc/os-release`, for example `debian 13` or `ubuntu 24.04`.
    One pair of matching quotes around a value is removed, and each part must match `^[a-z0-9._-]+$`.
    The helper reads only `/etc/os-release`, with no fallback to `/usr/lib/os-release`, its link target on Debian and Ubuntu.
    A missing file, a missing or repeated key or a value of another form exits 1, so Debian testing and unstable, which have no `VERSION_ID`, exit 1).
    `approver_keys` (`<key id> <SHA256 fingerprint>` for each key of `/etc/seawall-target/approvers`, one per line, `none`, or `invalid <reason>`, with the line `hardware-keys-only` first on a target that takes hardware keys only, [check_library.md](check_library.md), "Approver-signed plans").
    `sshd_option <keyword>` (the keyword's value in `sshd -T`, one value per line in its order, or `unset` when `sshd -T` prints no line of it.
    The value of `setenv`, `forcecommand`, `authorizedkeyscommand`, `authorizedprincipalscommand` and `subsystem` can hold a credential, so the helper prints `set` in its place, or `none` when `sshd -T` says so).
    `sshd_host_keys` (`absent`, or one line `<path> <type> <mode> <owner> <group>` for each existing file that a `hostkey` line of `sshd -T` names, sorted by the path).
    `sshd_match_keywords` (the keywords that the `Match` blocks of `/etc/ssh/sshd_config` and its `Include` files set, one per line and sorted, or `none`).
    `ssh_password_login` and `sshd_match_keywords` exit 1 when the files include each other too often or too deeply.
    `listening_ports` (`<tcp or udp> <port> <local or non-local> <unit or -> <yes or no>` for each listening socket, one per line and sorted, or `none`).
    `firewall_input` (`<manager> <policy> <loopback guard> <SSH limit>`: `none`, `ufw`, `firewalld`, `nftables` or `mixed`, then `drop` or `accept`, then `yes` or `no` twice).
    `seawall_tables` (`<table> <loaded or missing>` for each Seawall firewall file, one per line and sorted, or `none`).
    [check_library.md](check_library.md), "Firewall values", defines the fields of these three.
    `unit <unit>` (`not-found` for an inactive unit that systemd does not find, or `<unit file state> <active state>`, such as `enabled active`, with `-` as the unit file state of a unit with no unit file).
    `active_units` (`<name> <type> <active state> <sub-state> <restarts>` for each service that is `active`, `reloading`, `refreshing`, `activating` or `failed`, one per line and sorted by name, with `-` as the type of a unit that has none, and without the running services of Seawall's own sockets.
    A list with no service exits 1).
    `file_meta <path id>` (`absent`, or `<type> <mode> <owner> <group>` of the path behind the id).
    `glob_meta <glob id>` (`absent`, or one line `<path> <type> <mode> <owner> <group>` for each match of the patterns behind the id, sorted by the path).
    Both file facts take only an id of a closed table and never follow a link at the end of a path.
    [check_library.md](check_library.md), "Facts", gives their forms.
    `config_value <file id> <key>` (the effective value of a listed key of a configuration file, `present` for a key without a value, or `unset`).
    `pam_stack <service>` (the rules of a listed PAM service with its includes expanded, one per line as `<type> <control> <module> <arguments>`, `absent` or `none`).
    `limits <item>` (the hard limit of the item for every user: a whole number, `unlimited` or `unset`, with `unlimited` for a negative `maxlogins` or `maxsyslogins`).
    The rules of these three are in [check_library.md](check_library.md), "Facts".
    `accounts` (one line of 15 fields per account of `/etc/passwd`, never a password hash).
    `groups` (`<name> <GID> <members or ->` per group).
    `shells` (one path of `/etc/shells` per line, or `none`).
    `root_path` (`<folder> <type, absent or relative> <mode> <owner> <group>` per folder of root's `PATH`).
    `shell_settings` (three lines, the umask of the system's login files, the umask of root and `TMOUT`).
    The fields of these five are in [check_library.md](check_library.md), "Facts".
    `sudo_defaults` (`<name> <value> <scope>` for each `Defaults` setting, one per line and sorted, or `none`).
    `sudo_rules` (`<file> <users> <run-as> <tags> <command>` for each command of each rule, one per line in the order that sudo reads them, or `none`).
    [check_library.md](check_library.md), "Sudo values", gives the fields of both.
    `package_versions` (`<name> <architecture> <version> <source> <source version> <state>` for each package that dpkg has in a state other than `not-installed` and `config-files`, one per line, sorted by the name and then the architecture.
    A status file with no such package exits 1).
    `apt_sources` (`<type> <URI> <suite> <components>` for each enabled package source, one per line in the order in which apt reads them, or `none`.
    A user and password in a URI print as `***@`, and a query or a fragment does not print.
    Except for the public archives of Debian and Ubuntu, a path prints as `/***`, and a suite or a component with a path in it as `***`).
    `apt_sources_unsigned` (`<option> <type> <URI> <suite> <components>` for each enabled package source with the option `trusted` or `allow-insecure` set to yes, with the same hidden parts, or `none`).
    [check_library_advisories.md](check_library_advisories.md), "Facts", gives the fields of the first two, and [check_library.md](check_library.md), "Kernel and boot values", the rules of the third.
    `scan` (the files of the local file systems that belong to a class, such as `setuid` or `world_writable`, with 0 to 16 paths to leave out as arguments).
    [check_library.md](check_library.md), "The scan", gives the lines and the limits of the last one.
    `sysctl <key>` (the running value of a kernel setting, `empty` or `absent`).
    `sysctl_persisted <key>` (the value that `systemd-sysctl` sets at boot, `empty` or `unset`).
    `kernel_release` (the release of the running kernel).
    `kernel_cmdline <parameter>` (the value of a listed boot parameter, `present` for one without a value, or `absent`).
    `kmod <module>` (`<loaded or not-loaded> <loadable, disabled or absent>`).
    `grub_password` (`set` or `unset`).
    `banner <banner id>` (`absent`, `os-info` or `no-os-info` for a login banner).
    `apparmor` (`disabled`, or `enabled <profiles in enforce mode> <in complain mode> <unconfined processes with a profile>`).
    `apt_setting <key>` (`true`, `false`, the text of a listed key of APT, or `unset`).
    [check_library.md](check_library.md), "Kernel and boot values", gives the rules of these nine.
    `nonce <nonce>` (`unused`, `held` or `used`: whether the signed block with this nonce, 32 lower-case hex digits, can still change the target, [check_library.md](check_library.md), "Approver-signed plans").
    `mount <mount id>` (`not-separate`, or `<file system type> <options>` of the mount at the folder behind the id).
    `mount_persisted <mount id>` (the options that the next boot mounts with, or `none`).
    [check_library.md](check_library.md), "Mount options", gives the rules of both.
    `audit_status` (`not-installed`, or `<enabled flag> <failure flag> <backlog limit>`).
    `audit_ruleset <ruleset>` (`complete`, or `missing <n>`, the number of rules of the ruleset that the kernel does not have).
    `audit_ruleset_persisted <ruleset>` (the same for the rules in `/etc/audit/rules.d`).
    [check_library.md](check_library.md), "Audit rules", says when a rule is covered.
    `time_sync` (`ntp=<yes or no> synced=<yes or no> local_rtc=<yes or no>`).
    The firewall part of `listening` reads `nft list ruleset` and leaves out tables with `flags dormant`: `blocked` when an input chain of the type `filter` with `policy drop` has no accept rule for the port, `restricted` when every such accept rule carries a source-address match, and `allowed` otherwise, when the helper is unsure, when the ruleset takes too much work to read or when its text is not clear ([check_library.md](check_library.md), "Firewall values").
    A rule that hands the packet to a program, such as `queue`, counts as an accept rule.
    A `ct state` verdict map that accepts only `established` and `related` does not count as an accept rule.
    A rule limited to one address family by an `ip` or `ip6` header match counts only for that family.
    When the first read gives `allowed`, `listening` reads the ruleset a second time and prints that result, because a list that is read during a load can show a chain without its `policy drop`.
    [helper/install.md](../../helper/install.md) lists the facts for the operator.
*   **Step types:** `ssh_disable_password_login` (reachability-affecting).
    `account_lock <name>`.
    It runs `usermod -L -e 1`, which locks the password and expires the account, so sshd refuses a key login too.
    `firewall_restrict_port <port> <allowed addresses>` (reachability-affecting).
    Its table is loaded again after a reboot once the step is confirmed ("The helper").
    [helper/install.md](../../helper/install.md) gives what each step and its reverse run.
*   **Accounts that `account_lock` locks:** `admin`, `debian`, `guest`, `pi`, `test`, `ubuntu` and `user`.
    The helper holds this list, and the check `default-account-unlocked` of `accounts.toml` reads the same accounts, in the same order.
*   **Health types,** run from the tool's machine: `ssh_reconnect`.
    `tcp_connect <port>`.
    `ports_unchanged`.
    `units_unchanged`.
    `fact_value`.
    Each runs under a time limit and gives a pass, or a fail with a reason.
    *   `ssh_reconnect` makes a new SSH connection as `seawall-read` with the pinned host key and reads `helper_checksum`, as `scope_check` does.
        It passes when the checksum is the one of the helper that ships with the tool.
        It fails with `helper_checksum_mismatch`, with a reason of the read (`read_key_invalid`, `unreachable`, `auth_refused`, `host_key_mismatch`, `cannot_read`, `helper_refused`, `helper_failed`), or with `timeout`.
        Its limit is 20 seconds, below the 30-second call timer of a read, so a stalled call gives `timeout`.
        sshd closes its listening socket for a moment when it reloads, as `ssh_disable_password_login` and its reverse make it do.
        So when the target refuses, resets or closes the connection before it shows its host key, the check waits 250 milliseconds and connects again, inside the same 20 seconds.
        When the limit ends these attempts, the reason is `timeout`, also for a target that refuses every connection.
        Every other failure ends the check at once: another host key, a refused sign-in, a connection lost after the host key, a connect with no answer in 10 seconds, a failed name lookup, a wrong helper checksum and any answer of the helper.
        With more than one attempt, `detail` ends in `, after <n> attempts to connect`, for a pass and for a fail.
        When the limit ended the attempts, it also names the last failed connection.
    *   `tcp_connect` makes one TCP connection to the port on the target and closes it at once, with nothing sent.
        It passes when the connection opens, and fails with `connect_failed` or `timeout`.
        Its limit is 10 seconds, with the name lookup inside it.
    *   The other three compare the target after the step with its state from before the step.
        "Health types" of [check_library.md](check_library.md) gives their rules, their reads and what they leave out.
        No step type that the helper performs today has one of them.
    *   The `outputs` of the fix flow's record line hold `health`, `argument` (the port, the fact with its words for `fact_value`, or null), `passed`, `reason` (null for a pass), `item` and `detail`.
        `item` is what one of the three comparing checks failed on: the port as `tcp/5432`, the unit, the value that was read, or the name of a fact that it failed to read.
        In every other case it is null.
        A comparing check also has `after`, the state that it read after the step.
        `detail` holds fingerprints, checksums, addresses and what was compared, never key material.
    *   The fix flow does not check "from an allowed address" before it applies.
        The gateway cannot know the address that the target sees: behind NAT, such as the user-mode network of the range, the target sees another address than the gateway's local one.
        The health checks `ssh_reconnect` and `tcp_connect` after the apply, the guard delay and the reverse on a failed health check cover a firewall step that shuts the tool out.
        `tcp_connect` records the source address it used in `detail`.

### Check files

The checks are `[[check]]` entries of the area files of `checks-library/`, one file per area, in the format of "Check format" in [check_library.md](check_library.md).
`crates/checks` loads them and refuses any unknown key, at any level.
The gateway builds them into itself and loads them once at start: a library that does not load ends the start.
A check has an `id`, a `class` (`reversible` or `human-only`), the distributions it runs on (values of `os_release`), its profiles, its reads (each a fact of "Closed lists", its argument, and the comparison that makes a finding), and for class reversible a `fix`: one step type with its parameters.
The health checks of a plan come from its step type.
The reverse is always "restore the saved state" and is not written in the file.

The state of a check on a target is the state of "Check format" in [check_library.md](check_library.md): `finding`, `clean`, `check_failed` or `not_checked`, or no line at all for a check that does not list the target's distribution.
A finding wins over a failed read.
`clean` needs every read complete.
A failed read is `check_failed` with the reason `read_failed`, a read that ended at a line that the helper does not know with `cannot_tell`, a read past its deadline with `deadline`, and a value that the fact cannot print with `unexpected_value`.
`boot-os-supported` adds two reasons of `check_failed`: `release_unknown` for a Debian or Ubuntu release that its table does not have, and `clock_too_early` when the day of the tool's machine is before the day on which the table was read.
A read whose fact, or the id in its argument, the helper on the target does not know fails with `helper_too_old`.
A check whose failed reads all have that reason, and that is not a finding, is `not_checked` with `helper_too_old`.
So is a check whose `scan` is not whole, with `scan_incomplete` ([check_library.md](check_library.md), "The scan").
A target whose `os_release` read failed, or gave a value of another form, has no known distribution: each check is `check_failed` with `no_distribution`.
A check whose required check (`requires`) is not `clean` is `not_checked` with `requirement_not_met`.
A finding has items: one for each account, port, package or unit of the finding.
Its key is the argument of the read.
For a read that takes no argument, the key is the fact's name.
A finding of a line comparison has other keys: `any_line` gives one item for each matching line, keyed by field 1 of the line, such as a keyword of `sshd_match_keywords` or a service of `active_units`, with all fields of the line in `fields`.
For `unit`, whose field 1 is the unit file state, and for `file_meta`, whose field 1 is the file type, the key is the argument of the read.
For `package_versions`, the key is `<name>:<architecture>`.
For `sudo_rules`, `apt_sources` and `apt_sources_unsigned`, the key is the whole line.
`has_line` gives one item for each matching line, keyed by the whole line, with empty `fields`.
The plan of a finding item holds the words of the `apply` command form after the step type: none, the account name, or the port and the allowed addresses.

| Check | Area file | Finding when | Class | Fix | Health, from the step type |
| --- | --- | --- | --- | --- | --- |
| `ssh-password-login` | `ssh.toml` | Password login is enabled | reversible | `ssh_disable_password_login` | `ssh_reconnect` |
| `default-account-unlocked` | `accounts.toml` | An account from the helper's account list exists and is not both password-locked and expired | reversible | `account_lock` | `ssh_reconnect` |
| `management-port-public` | `firewall.toml` | Port 8080 listens on a non-local address and the firewall allows it | reversible | `firewall_restrict_port` | `ssh_reconnect`, `tcp_connect` |
| `package-below-fixed` | `packages.toml` | `libde265-0` is below its fixed version for the target's distribution (`version_below`, with a comparison of its own for each release but Debian 12) | human-only | None | None |

Each of the four runs on Debian 13, Debian 12, Ubuntu 24.04 and Ubuntu 22.04 and is in the profiles `baseline` and `strict`.
The other built-in checks are in [check_library_catalogue.md](check_library_catalogue.md).

| Class | Fix card | Approval | Applied by the tool | Automatic reverse on failed health check |
| --- | --- | --- | --- | --- |
| reversible | Yes | Required | Yes | Yes |
| human-only | Advice only | Not applicable | No | Not applicable |

### Processes on the tool's machine

```text
 operator ── seawall (command line)
                 │ /run/seawall/gateway.sock   (group decides view or approve)
                 ▼
        seawall-gatewayd   (user seawall-gw)
        scope file, read-only SSH key, approval state, the record
        owns the check flow and the fix flow
                 │ /run/seawall-executor/executor.sock (only seawall-gw can connect)
                 ▼
        seawall-executord  (user seawall-exec)
        write SSH key
                 │
   ==== SSH ====================================================
   target:  seawall-read ── seawall-helper inspect      (from the gateway)
            seawall-write ── seawall-helper apply / confirm / reverse (from the executor)
```

*   **The gateway service** is the only writer of the record.
    It runs checks itself over SSH as `seawall-read`.
    Two of its arguments name the scope file (`--scope <file>`) and the private key of `seawall-read` (`--read-key <file>`).
    Two more name the approvers files of the tool's machine, `--approvers <file>` and `--approvers-revoked <file>`, read at each `fix_approve` and `scope_check` and before each `cancel` ([check_library.md](check_library.md), "Approver-signed plans").
    It reads the scope file at each `scope_check`, `check`, `report`, `retest`, `fix_plan`, `fix_approve`, `fix_reverse` and `fix_settle` request, and the read key at each `scope_check`, `check`, `retest`, `fix_plan`, `fix_approve` and `fix_settle` request.
    A `fix_settle` with nothing to settle does not read the key.
    At start it reads neither, unless the record leaves plans open: recovery then reads both, and calls the executor, to settle them ("Unfinished actions").
    So an edit of the scope file needs no restart, and a missing file gives a refusal or a failed check instead of a failed start.
    A target's `profile` key in the scope file names the profile that `check` runs on it.
    The area files of the check library are built into the gateway, as the helper is, so the gateway takes no argument for them.
    For a fix it writes the intent, sends the plan to the executor, runs the health check, and writes the outcome.
    Five more arguments are optional.
    `--config <file>` (default `/etc/seawall/config.toml`) is read at each `fix_plan` for the guard delay and the plan expiry, at each `check` and `retest` for the check deadline and the table `[advisories]`, and at start and at each `advisories_import` and `advisories_status` for that table.
    `--executor-socket <path>` (default `/run/seawall-executor/executor.sock`) names the socket of the executor.
    `--lookup-socket <path>` (default `/run/seawall-lookup/lookup.sock`) names the socket of the lookup service, which `domain_prove`, `discover` and `domain_daily` ask.
    `--advisories-dir <dir>` (default `/var/lib/seawall/advisories`) is the folder of the gateway's own copy of the security data ([check_library_advisories.md](check_library_advisories.md), "Import").
    `--content <dir>` (default `/var/lib/seawall/content`) names the content folder: the draft check files, each under the digest of its bytes ([models_local_operation.md](models_local_operation.md), "The content store").
    The packaged unit passes only `--content` and `--advisories-dir` of the five, because the defaults are the packaged paths.
    At start, after it settles unfinished actions and before it answers, the gateway imports the security data.
    At start it takes an exclusive lock on the file `gateway.lock` in the record folder and holds it until it exits, so a second gateway on the same record exits with code 1.
    It opens the record folder once, and takes the lock and opens the writer through that handle, so both belong to the same folder ("Record", "One record").
    It writes only to the record that it read at its start ("Record", "One record").
    A second gateway on a socket that a gateway listens on also exits with code 1.
    The probe of an existing socket never waits, so on Linux a process that accepts nothing on it counts as listening too.
*   **The executor service** holds the write key and does one thing: it runs `seawall-helper` on the target named in a plan, as `seawall-write`.
    Its arguments are `--socket <path>`, `--write-key <file>`, `--scope <file>` and `--gateway-user <name>`, all required.
    It exits 2 for a usage error and 1 when it cannot start: an unknown `--gateway-user`, or a socket that another executor listens on (a stale socket is removed, as for the gateway).
    The details:
    *   Caller.
        At start it looks up the uid of `--gateway-user`.
        It reads the peer uid of each connection (`SO_PEERCRED` on Linux, `getpeereid` on macOS).
        Any other uid gets `{"ok":false,"error":"not_allowed","detail":null}`, and the connection closes before a request is read.
        The socket has mode 0666 because the executor's user cannot give it to the gateway's group, so the uid check is the gate.
    *   Framing.
        One JSON object per line, at most 64 KiB (`line_too_long`, then the executor closes the connection).
        A request line must arrive within 60 seconds of the connect or of the previous response, and a response must be taken within 60 seconds.
        It serves at most 8 connections at once.
        A connection over the limit gets `{"ok":false,"error":"busy","detail":null}`, and the connection closes before a request is read.
    *   Requests: `{"op":"apply","target":<name>,"plan_id":<id>,"step":<step type>,"params":[<word>...],"guard_delay":<seconds or null>,"block":<plan block>,"signature":<armored SSHSIG>}`, `{"op":"confirm","target":<name>,"plan_id":<id>}` and `{"op":"reverse","target":<name>,"plan_id":<id>}`.
        They become the helper commands `apply <step> <params...> <plan id> [<guard delay>]`, `confirm <plan id>` and `reverse <plan id>`.
        `cancel` has the fields of `apply` and becomes `apply cancel <step> <params...> <plan id> [<guard delay>]`.
        The executor writes the block and the signature of `apply` and `cancel` to the helper's standard input, which checks them, and refuses either without them, or with more than 8192 bytes of them, as `malformed_request`.
        Before it connects, the executor checks the words with the forms of `crates/protocol`, the ones the helper uses, so no word can split or carry a shell character: the plan id `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, a guard delay a JSON integer from 30 to 3600, and for `params` the words of each step type: none for `ssh_disable_password_login`, for `account_lock` an account of the helper's account list that is not `root`, `seawall-read` or `seawall-write`, and for `firewall_restrict_port` a port from 1 to 65535 and the full allowed-address form of "Check files".
    *   Target.
        A request names the target by `name` only.
        The executor reads the scope file at each request, so the host, the port and the pinned host key come from the operator's file, and a compromised gateway cannot point the write key at a host outside the scope.
    *   Gate.
        Before each mode, on one SSH session as `seawall-write` with the write key, it runs the gate of `scope_check`: the host key must equal the pin, and `seawall-helper inspect helper_checksum` must equal the SHA-256 of the shipped helper.
        Same timeouts (connect 10 seconds, the gate 30 seconds), output limit (64 KiB) and exit mapping.
        For `confirm` and `reverse`, the executor tries its connection again by the rule of `ssh_reconnect`, inside the 30 seconds of the gate.
        For `apply`, it makes one attempt ("Stop"), and for `cancel` too, because a plan whose `cancel` failed stays open, and the next `fix_settle` or start of the gateway asks again.
        It never tries again after the target shows its host key, so it sends each mode command at most once.
        As in `scope_check`, any one-line value that is not the checksum of the shipped helper is `helper_checksum_mismatch`, also a value that is not a checksum at all.
        A gate that fails runs no mode.
        The mode command then has 90 seconds: the helper's 60-second lock wait plus the 30 seconds of a call.
        The session's inactivity timeout covers those 90 seconds.
    *   Reasons, in this order: `line_too_long`, `malformed_request` (not a JSON object or `op` not a string), `unknown_operation`, `malformed_request` (a missing field or a field of the wrong form), `scope_file_invalid`, `not_in_scope`, then the gate's `write_key_invalid`, `unreachable`, `host_key_mismatch`, `auth_refused`, `helper_checksum_mismatch`, `cannot_read`, `helper_refused` and `helper_failed`, then the mode's.
        A mode exit 1 is `mode_failed` (the target is as before), 2 is `mode_failed_changed` (the target can be changed and the saved state stays), 3 is `plan_in_use` (another run of the helper holds the plan id or its nonce, so that run can change the target) and 64 is `helper_refused`.
        A failure before the mode command starts is `unreachable`, or `auth_refused` when the target refuses the sign-in.
        A target that refuses, resets or closes each connection before it shows its host key gives it at once for `apply` and `cancel`, and when the 30 seconds of the gate end for `confirm` and `reverse`.
        With more than one attempt to connect, the `detail` of a failure ends in `, after <n> attempts to connect`, also when the mode command failed, which is sent at most once.
        Once the mode command has started, every other result is `no_result`: another exit status, no exit status, output over 64 KiB, a lost channel or connection, or the timeout.
        The target can then have changed.
    *   Responses: `{"ok":true,"error":null,"detail":null,"op":<op>,"target":<name>,"plan_id":<id>,"host_key":<SHA-256 fingerprint>,"helper_checksum":<sum>}`, or `{"ok":false,"error":<reason>,"detail":<text or null>}` with `host_key` and `helper_checksum` when the gate learned them.
        For `host_key_mismatch`, `detail` holds the pinned and the offered fingerprints.
    *   The executor writes no record line: the gateway is the only writer of the record.
        It logs one line for each request to standard error, with no key material.
*   **The lookup service** `seawall-lookupd` asks the DNS servers of the internet, a certificate search service and the address registries for domain assessment and parses their answers, so the gateway does not.
    With the argument `--certspotter`, which the unit does not pass, it also asks a second certificate search service, Cert Spotter.
    It runs as `seawall-lookup`, holds no key and writes no record line.
    It listens on `/run/seawall-lookup/lookup.sock`, where only root and `seawall-gw` can connect.
    The gateway asks it for `domain_prove`, `discover` and `domain_daily`.
    Only `discover` asks for certificates and for the owners of addresses.
    [domain_assessment.md](domain_assessment.md), "The lookup service", gives its messages, limits and sandbox.
*   **Roles** are two system groups, `seawall-operators` and `seawall-approvers`.
    The gateway reads the caller's user from the socket.
    A user is in a group when the group is the user's primary group or the user is in its member list.
    A member of the approvers group is an approver, also when it is in the operators group too.
    An approver can run every gateway operation.
    An operator can run `scope_check`, `check`, `status`, `report`, `fix_plan`, `plan_show`, `fix_settle`, `retest`, `stop`, `advisories_import`, `advisories_status`, `evidence_export`, `draft_add`, `domain_add`, `domain_prove`, `discover` and `domain_daily`.
    Only an approver can run `fix_approve`, `fix_decline`, `fix_reverse`, `resume`, `check_approve` and `check_withdraw`.
    Any other user has no role.
*   **Messages** on the sockets of the gateway and the executor are one JSON object per line: a request with `op` and its arguments, and a response with `ok` or `error` and a result.
    Gateway operations: `scope_check`, `check`, `status`, `report`, `fix_plan`, `plan_show`, `fix_approve`, `fix_decline`, `fix_reverse`, `fix_settle`, `retest`, `stop`, `resume`, `advisories_import`, `advisories_status`, `evidence_export`, `draft_add`, `check_approve`, `check_withdraw`, `domain_add`, `domain_prove`, `discover`, `domain_daily`.
    `advisories_import` and `advisories_status` import the security data of the distributions and give its state ([check_library_advisories.md](check_library_advisories.md), "Import").
    [models_local_operation.md](models_local_operation.md), "Drafts, the content store and approval", gives `draft_add`, `check_approve` and `check_withdraw`, which store a draft check file, approve it and withdraw it.
    [domain_assessment.md](domain_assessment.md), "Gateway operations", gives the last four.
    Executor operations: `apply`, `cancel`, `confirm`, `reverse`.
    On the gateway socket, every request of a user with a role, but an answered `plan_show`, `status`, `report`, `advisories_status` and `advisories_import` that finds no change, and a `fix_settle` that finds nothing to settle or that the plan table refuses ("`fix_settle`"), writes at least one record line, a `scope_check` of several targets writes one line for each target, a run of `check` writes its `run` lines, one `read` line for each read and one line for each check and target, or one target line for a target on which no check has a line, a `retest` writes its `run` lines and one line for each check that it runs ("Re-test"), a `domain_daily` writes an `intent` line, one line for each domain and an `outcome` line, and a `discover` writes an `intent` line, the lines of its proof check, of each outside check and of each host that is new, changed or gone, and an `outcome` line.
    A line on a stop place that is not a `stop` is the exception: it does not run and writes no record line (below).
    An import of security data writes one line for each release whose data changed or was refused, or one for a generation that was refused as a whole.
    Every response after a written line carries `fingerprint`, the fingerprint of the last line the request wrote.
    A refused request gets `error` with one of these reasons, checked in this order: `line_too_long` (a line over 64 KiB, after which the gateway closes the connection), `no_role`, `malformed_request`, `unknown_operation`, `not_allowed` and `not_available` (an operation that this version does not build).
    The fields of `fix_plan`, `fix_approve`, `fix_decline`, `fix_reverse`, `fix_settle`, `draft_add`, `check_approve` and `check_withdraw` are checked after `not_allowed`, as `malformed_request`.
    The refusal line of a line that is too long or is not a JSON object has `request` null, and `unread` with the number of bytes that the gateway read and their SHA-256.
    So has every line of a user without a role, with `action` null, and the gateway does not parse the request.
    Every other line keeps the request without its field `text`, whatever `op` is, because that field can hold a draft with a secret.
    When the record write fails, the response is `record_failed` with no `fingerprint`, and the gateway takes back what the write left.
    While another record is at the path, every line fails in this way ("Record", "One record").
    A user without a role cannot fill the record, because a line can never be removed:
    *   The first refused request of a user, `no_role` or `line_too_long`, writes its line and opens a window of 60 seconds.
        The gateway counts the later ones in the window and answers them with `error` and no `fingerprint`.
        At the end of the window it writes one line with the count, which opens the next window.
        A window that ends with nothing counted is removed.
    *   At most 4 users have a window of their own at a time.
        The requests of all other users without a role go into one shared count, which names no user.
        So all of them together write at most 5 lines in a minute, whatever the number of accounts, about 3.2 MB a day.
    *   The shared count also takes connections that the gateway closed for lack of a place: those of a user without a role, and those that found no lookup place as a user not seen with a role.
        The role of the second kind was never read, so the count can hold a connection of an operator or an approver.
        The accept loop and the threads of the connections add to an atomic number and take no lock for it, because the lock of the counts is held over a write to the disk.
        The thread of the counts takes that number at least once in each window length, and the end by SIGTERM or SIGINT takes it too.
        A connection of a user with a role that finds no other place leaves no line and no count.
    *   A line that cannot be written also uses up its window, so refused requests do not try to write to a broken record again and again.
        Its request goes into the count.
    *   One thread writes the counts.
        SIGTERM and SIGINT write every open count, then end the gateway with code 0.
        A failed write of a count ends neither the thread nor the stop, also when standard error cannot take the message about it.
        Another thread prints every message of the gateway from a queue of 64, so a standard error that blocks holds up neither of them.
        It holds back no answer, no `outcome` line and no new connection either.
        A message that finds the queue full is lost, and the next one that gets a place names the number of the lost ones.
        The stop waits at most 2 seconds until the messages are printed.
        The text of a panic goes the same way, without a backtrace.
        The thread that panics waits for a place in a full queue and then for the print, together also at most 2 seconds, and only then frees its locks.
        SIGKILL, a crash or a power loss loses the open counts.
        They cover at most the last minute, and about the last 2 minutes for closed connections, unless writes to the record failed.
    *   The counts have a lock of their own, which a request of a user with a role never takes.

    The gateway reads the caller's user when it accepts a connection.
    Each role has places of its own, so that no role can take the places of another:

    | Places | Number | For |
    | --- | --- | --- |
    | No role | 8 | All users without a role together, at most 4 for each user |
    | Operator | 24 | Users with the role operator, at most 4 for each user |
    | Approver | 24 | Users with the role approver, at most 4 for each user |
    | Stop, operator | 4 | One `stop` each, at most one place for each user |
    | Stop, approver | 4 | The same for approvers |
    | Lookup, not seen with a role | 40 | The role lookup of these users, at most 5 for each user |
    | Lookup, operator | 20 | The role lookup of users whose last lookup gave this role, at most 5 for each user |
    | Lookup, approver | 20 | The same for approvers |

    No group borrows a free place of another, because the gateway cannot take a place back.
    So the gateway has at most 64 connections that it serves and 80 that wait for a role.
    *   **Lookup places.** The accept loop reads the user id, takes a lookup place and starts the thread of the connection, which looks up the role.
        The loop never looks up a role itself: on the target distributions, systemd answers for a user id with no entry in the user file, and under a flood of such ids it stops for about 1 second at a time.
        Every connection gets a fresh lookup.
        The gateway keeps the last role of each user who had one, in memory only, and it decides only which lookup places the user has.
        A lookup that gives no role removes the entry.
        So does a directory that reports a known user as missing, such as while it is offline.
        A lookup that ends with an error leaves the entry as it is, because the error does not show that the role is lost.
        When there is no entry, it enters the role of the memberships that the gateway did read, if they give one.
        The connection then gets only the role of the memberships that the gateway did read.
        So users without a role cannot take the lookup places of an operator or an approver whom the gateway has seen.
    *   **The start.** Before the socket binds, the gateway looks up the role of each user that the member lists of the two groups name, so that a restart does not forget them.
        Each group has a thread for its member list and 8 threads for its members, so a lookup that hangs delays only its own member.
        When 8 lookups of one group hang, its later members wait until one ends, and the other group is not affected.
        A lookup of a group that hangs holds up the members of both groups, because the role of each member needs both.
        The start waits for these threads for at most 5 seconds, and they then go on.
        A lookup that gives no role and a missing group add no entry and do not stop the start.
        A member list does not name a user who has the group only as the primary group.
    *   **Stop places.** With the role, the lookup place becomes a place of the role in one step.
        A user with a role who finds none gets a stop place.
        There the gateway reads one line, which must arrive whole within 5 seconds.
        It runs and answers a `stop`, then closes the connection.
        On anything else, it closes the connection with no response.
    *   **No place.** The gateway closes a connection that finds no place, with no response.
    *   **Backlog.** The socket has a backlog of 128, not the limit of the kernel, which is 4096 on the target distributions.
        The queue is first in, first out, so a flood of connects delays an operator by the short queue in front of them.
        A blocking connect waits while the queue is full, and the wait has no guaranteed limit.

    "Limits" in [docs/threat-model.md](../threat-model.md) says what local users can still do.
    A request line must arrive whole within 60 seconds of the connect or of the previous response, so a line sent one byte at a time cannot hold a connection.
    The gateway closes a connection that misses that deadline, or that does not take a response for 60 seconds.
*   **Scope file.** The scope file is TOML of at most 1 MiB, with a list of `[[target]]` tables, an optional list of `[[domain]]` tables and no other key.
    [domain_assessment.md](domain_assessment.md), "Scope file", gives the rules of a `[[domain]]` table, and `domain_add`, `domain_prove`, `discover` and `domain_daily` read the domains.
    Each target has `name` (`^[a-z0-9][a-z0-9.-]{0,62}$`), `host` (a DNS name or an IP address), `port` (default 22) and `host_key`, one OpenSSH public key line of type `ssh-ed25519`.
    The optional `scan_exclude` lists 0 to 16 absolute paths that the `scan` of the target leaves out ([check_library.md](check_library.md), "The scan").
    An unknown key, a duplicate name, a bad value or another host-key type makes the whole file invalid.
*   **`scope_check`.** `{"op":"scope_check"}` checks every target of the scope file, one after the other in file order, and `{"op":"scope_check","target":"<name>"}` checks one.
    A `target` that is not a string is `malformed_request`.
    For each target, the gateway connects as `seawall-read` with the read key, accepts the target only when its host key equals the pinned key, comment left out, runs `seawall-helper inspect helper_checksum` and compares the result with the SHA-256 of the helper that ships with the tool.
    The connect has a timeout of 10 seconds and the whole call one of 30 seconds.
    The SSH calls run with no record lock held.
    Every record line has component `gateway` and action `scope_check`, and it never holds key material:
    *   A missing, unreadable or invalid scope file is refused as `scope_file_invalid`, and a named target that the file lacks as `not_in_scope`, with no connection.
        Each writes one `refusal` line, and the response is `{"ok":false,"error":<reason>,"fingerprint":<fp>}`.
    *   Otherwise the gateway writes one line for each target, and the response is `{"ok":true,"targets":[{"target":<name>,"state":"clean"|"refused"|"check_failed","reason":<reason or null>,"approver_keys":<object or null>,"fingerprint":<fp>}...],"fingerprint":<fp of the last line>}`.
        A scope file with no target writes one `check` line with state `clean` and `outputs` `{"targets":0}`, and gives `targets` `[]`.
        A target whose scope-file `profile` names no profile of `Library::profile` gets a `refusal` line with `profile_unknown` and `profile` in `outputs`, state `refused` in the response, and no connection.
        The other targets are checked as usual.
    *   A host key that differs is a `refusal` line with `host_key_mismatch` and the SHA-256 fingerprints of the pinned and the offered key.
        The connection ends before sign-in, so no command runs.
    *   A helper checksum that differs is a `refusal` line with `helper_checksum_mismatch`, the expected and the installed checksum.
        Any one-line UTF-8 value that is not the checksum of the shipped helper counts as a checksum that differs, also a value that is not a checksum at all.
    *   When both match, the line is a `check` with state `clean` and the host-key fingerprint and the checksum.
    *   Approver keys.
        The gateway loads `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` once per request, after the scope file and before any connection.
        For each target whose gate passes, it then reads `approver_keys` in a second call as `seawall-read`, with the same timeouts, and compares it with those files ([check_library.md](check_library.md), "Approver-signed plans").
        The response entry gets `approver_keys` `{"missing":[<key id>...],"revoked":[<fingerprint>...],"invalid":<reason or null>,"error":<reason or null>,"detail":<text or null>}`, and the `clean` line holds the same object in `outputs.approver_keys`.
        `missing` holds each enrolled key of the tool's machine, not revoked, that the target lacks.
        When the first line of the value is `hardware-keys-only`, it leaves out the `ssh-ed25519` keys.
        `revoked` holds each revoked key that the target still enrolls.
        `invalid` is the reason of a target value `invalid <reason>`.
        `error` is `approvers_file_invalid` when the files of the tool's machine do not load (no read is made, and `detail` holds the error), a read reason when the read fails, `helper_too_old` for a helper that does not know the fact (`detail` holds the text of the failed read, for `host_key_mismatch` the pinned and the offered fingerprints), or `unexpected_value`.
        A target whose gate does not pass gets no read and `approver_keys` null.
        The target's state and reason stay those of the gate.
    *   When the tool cannot tell, the line is a `check` with state `check_failed` and a reason: `read_key_invalid` (no connection made), `unreachable` (a timeout, a refused connection or one that broke off), `auth_refused` (the target refused the sign-in), `cannot_read` (the helper exited 1), `cannot_tell` (it exited 1 because it does not know what a line of a file does, and the detail names the file and the line), `helper_refused` (it exited 64, and not for a fact or an id that it does not know) or `helper_failed` (any other exit, no exit status, output over the limit of the fact, output that is not UTF-8, no value, or more than one line from a fact of one line).
        An `unreachable` line has `"no_answer": true` only when nothing came back from any address of the target.
        A connect that timed out proves that only when it had at least 3 seconds.
        A line without the field does not say whether the target answered.
        A socket that cannot be reached makes the helper exit 1, which the record shows as `cannot_read` with the path of the socket.
        An answer that is cut makes it exit 4, which is `helper_failed`.
        In a batch, the entries that came through whole keep their results.
        So is the exit 127 of the login shell when the helper is missing.
        The state of a check adds its own reasons, given in "Check files": `read_failed`, `cannot_tell`, `deadline`, `unexpected_value`, `no_distribution`, `release_unknown`, `clock_too_early` and, for a `scan`, `owner_lookup_failed` for `check_failed`, and `requirement_not_met`, `helper_too_old` and `scan_incomplete` for `not_checked`.
        A one-line value that the fact does not allow is `unexpected_value`, not `helper_failed`.
    *   When a record write fails, the response is `record_failed`, and the remaining targets are not checked.
*   **`check`.** `{"op":"check"}` starts a run of the checks against every target of the scope file, one after the other in file order, and `{"op":"check","target":"<name>"}` against one.
    A `target` or a `profile` that is not a string, `null` included, is `malformed_request`.
    Operators and approvers can run it.
    Each target runs the checks of its profile, in id order: the request's `profile`, else the target's `profile` key in the scope file, `baseline` by default ([check_library.md](check_library.md), "Profiles").
    Every record line of a run has component `gateway`, action `check` and the run's id as `corr`:
    *   Refusals, each one `refusal` line, in this order, before the run starts: `scope_file_invalid` and `not_in_scope`, as for `scope_check`, `config_invalid` (the configuration file is read at each `check` and `retest` for `check_deadline_seconds` and the table `[advisories]` only, a missing file or a file without them gives 900 seconds and the defaults of the table, and the keys of `fix_plan` are not required), `profile_unknown` (a profile that `Library::profile` does not know, with `profile` in `outputs` and the target when its scope-file key named it), `run_in_progress` (one run of `check` goes at a time, beside at most one run of `retest`, and the line and the response hold the `corr` of the running run) and `run_id_failed` (`/dev/urandom` cannot give the run's id).
        The lock of the run table is held from the test of `run_in_progress` until the new run is in the table, so two concurrent `check` requests cannot both start a run.
    *   The run's id is `r` and 16 lower-case hexadecimal digits.
        The gateway writes the `run` line `started`, with `outputs` `{"phase":"started","targets":[<names>],"profiles":{<name>:<profile>},"hosts":{<name>:{"host","port","host_key"}}}`, with `host_key` the SHA-256 fingerprint of the pinned key, and answers at once: `{"ok":true,"corr":<id>,"targets":[{"target":<name>,"profile":<profile>}...],"fingerprint":<fp>}`.
        A thread of the gateway then imports the security data, with lines of action `import` and the run's `corr`, and checks the targets.
        One key and one runtime serve the whole run, and the SSH calls run with no record lock held.
        A scope file with no target writes `started` and `complete` at once.
    *   Each target gets one connection and one `inspect batch` call ("The helper"), which ends at the target's deadline: `check_deadline_seconds` of the configuration file, 900 by default, from the start of the target.
        The batch holds `helper_checksum`, then `os_release`, then each distinct read of the target's checks and of the checks they require, in check-id order and then read order, with the `scan` last.
        The gate decides from the first entry, with the function that `scope_check` uses, before any other value is used.
        When the host key and the helper checksum match, the gateway writes no line for the gate.
        A `host_key_mismatch` or a `helper_checksum_mismatch` writes the same `refusal` line as `scope_check`.
        A gate read that fails, or a batch that fails as a whole, writes one `check` line with state `check_failed`, `outputs` `{"reason":<reason>,"detail":<text>}` and no `check` key.
        A target that the gate stops gets no other line.
    *   On a target that passed the gate, the gateway writes one `read` line for each read of the batch after `helper_checksum`: `outputs` `{"fact","argument","status":"complete","value"}`.
        A value over 16 KiB is kept as `value_head`, its first 16 KiB, with `bytes` and `sha256`.
        A failed read has its reason as `status`, `value` null and `detail`.
        A read that misses the deadline fails with `deadline`.
    *   Each check of the target's distribution then writes one `check` line, with the state of "Check files".
        A check that a check requires is evaluated first.
        A check of another distribution writes none.
        A target that passed the gate gets the target line, one more `check` line, in two cases: no check has a line on it, or at least one check of the request names exact releases and none of those lists the target's release.
        A check that names every release of a distribution, such as `boot-os-supported`, does not count for the second case.
        The target line comes before the check lines of the target.
        A target with no known distribution gets none.
        The target line has state `not_checked`, reason `no_checks_for_distribution` and `outputs` `{"check":null,"checks":0,"reason":"no_checks_for_distribution","os_release":<value>,"profile":<profile>}`.
        So a target that only `boot-os-supported` checked, or that nothing checked, never counts as clean, also when the run ends between its two lines.
        A check line's `outputs` are `{"check":<id>,"class":<class>,"reason":<reason or null>,"items":[{"key","fields"}...],"results":[...],"os_release":<value or null>,"profile":<profile>,"reads":[<seq>...]}`, and a `not_checked` line with `requirement_not_met` adds `requirement`, the id of the required check.
        `profile` is the target's profile, or `requirement` for a check outside it that a check of the profile requires.
        When checks of the library do not run on the release of the target, each of these lines, the target line too, adds `checks_without_rule`, their number ([check_library.md](check_library.md), "Changes to the gateway's check flow").
        `reads` holds the `seq` of the `read` lines of `os_release` and of the check's reads.
        `items` holds the items of a finding, and is empty for any other state.
        Each result is `{"fact":<fact>,"argument":<argument or null>,"value":<value or null>}`, one for each read of the check in read order.
        The entry of a `scan` adds the object `scan`, which says whether the scan was whole ([check_library.md](check_library.md), "The scan").
        A value over 16 KiB has `value_head`, `bytes` and `sha256` in place of `value`, as on a `read` line.
        The state and the items come from the whole value.
        A failed read adds `read_reason`, the reason of the read, such as `cannot_read` or `deadline`, and `detail`, the first stderr line or the error text, cut at 4 KiB.
        When the `os_release` read failed, every check is `check_failed` with `no_distribution`, and the line holds `os_release_reason` and `os_release_detail` too, so the record says why the distribution is unknown.
    *   After the last target, the run writes its `run` line `complete`.
        A `stop` during the run stops it before its next target, and the run writes its `run` line `stopped` ("Stop").
        Both lines have `advisories` in `outputs`: the SHA-256 of the security data that the run used, by release.
        A record write that fails ends the run with no end line.
    *   `fix_plan` keeps the flow of one call for each read: the gate, then `os_release`, then each read of the checks once, skipping the reads of a check that does not list the target's distribution.
        When `os_release` gives no distribution, the gateway makes no further call to the target: every check is `check_failed` with `no_distribution`, and each of its reads has `value` null, the `read_reason` of the `os_release` read (`helper_failed` for a value of another form) and the detail "not tried without a distribution".
        After a read of a target ends as `unreachable`, `auth_refused` or `host_key_mismatch`, the gateway connects to that target no more in this request.
        Each remaining read of the target fails, with that reason as its `read_reason` and the detail "not tried after an unreachable read", "not tried after a refused sign-in" or "not tried after a host key mismatch".
        A cut-off at `os_release` keeps that detail, and every check is `check_failed` with `no_distribution`.
        After it, a check with a read not tried is `check_failed` with `read_failed`, unless another read is a finding.
        `fix_plan` runs one check and the checks that it requires, which have at most 12 reads in total ([check_library.md](check_library.md), "Check format"), so it takes at most 14 calls.
        Each call has 30 seconds, and the one of `scan` 270, so all calls end within 660 seconds.
        Its check lines have no `profile` and no `reads`.
        `crates/gateway/src/limits.rs` holds this bound, the size of a page and the longest response line, and the command line uses them.
        They follow from the limits of one check, so a new check raises none of them, and a test holds the built-in library to them.
*   **`status`.** `{"op":"status","corr":<run id>}`, with `"results":true,"target":<name>` and an optional `"from":<index>` for a page of the entries of one target, by an operator or an approver.
    It serves the runs of `check` and of `retest`.
    A `corr` or `target` that is not a string, a `results` that is not a boolean, `results` true with no `target`, a `from` that is not a whole number of 0 or more, or a `from` without `results` true is `malformed_request`.
    `status` without `corr` stays `not_available`.
    It writes no record line.
    A run in the run table keeps in memory what `status` needs of its `run`, `check` and `refusal` lines, such as the state, the reason, the item keys and the fingerprint, and never the `results`.
    `status` of that run reads them and no record.
    For an ended run, and for `results`, it reads the record as `report` does, and keeps the same parts of the lines of the run.
    It keeps whole entries only for the page that was asked.
    The answer is `{"ok":true,"corr","state","exit","targets":[{"target","profile","progress","counts","gate","no_checks"}...],"fingerprint"}`, with `fingerprint` the last fingerprint of the record read, or of the run's last line for a run read from memory.
    The run thread holds a guard that removes the run from the table when the thread ends, also by a panic.
    `state` is `running` while the run is in the run table, `complete` or `stopped` from its end line, and `interrupted` for a run with neither, as after a restart or a failed record write.
    `progress` is `checking`, `done`, `partial`, `waiting` or `not_run`.
    Targets run one after the other, so in an `interrupted` run only the last target with a `read`, `check` or `refusal` line can have lines missing.
    It is `done` when it has a gate line, which is all that such a target gets.
    It is also `done` when the ids of its check lines are those that its profile, or in a re-test the `checks` of the `started` line, gives for its distribution, required checks among them, and it has the target line exactly when that distribution gets one (`check_flow::has_every_line`).
    Otherwise it is `partial`, also when a line names a check that the library does not have, because another version of the library wrote it.
    A target gets its first line after its whole batch, so a target that was cut off during the batch has no line and is `not_run`.
    `counts` has the target's entries by state: `clean`, `finding`, `check_failed`, `not_checked` and `refused`.
    `gate` is `{"state","reason"}` of the target's gate line, or null.
    `no_checks` is `{"state","reason"}` of its target line, or null.
    A target whose lines have `checks_without_rule` has the same key, and another target has none.
    `clean_with_left_out` is the number of its clean checks whose scan left out folders, only above 0 ([check_library.md](check_library.md), "The scan").
    `exit` is 0 when every check line so far counts as accepted by `counts_as_accepted` with no exception ([check_library.md](check_library.md), "Exit codes").
    A gate line or a target line is not accepted, and a `stopped` or `interrupted` run gives 1.
    In a run of `retest`, `profile` is null, and `exit` is 0 only when every line is `clean`.
    With `results`, the answer adds `target`, `from`, `next` and `lines`, a page of the entries of the target's `check` and `refusal` lines in the form `{"target","check","state","reason","items","results","fingerprint"}`, each with the fingerprint of its own line.
    A gate refusal has state `refused`, a failed gate `check_failed`, and the target line `not_checked` with `no_checks_for_distribution`, each with `check` null, `items` `[]` and `results` `[]`.
    A `corr` that names no run is `{"ok":false,"error":"unknown_run"}`, a target that is not in the run `not_in_run`, a `from` above 0 that names no line `no_such_line`, and a record that cannot be read, or another record at the path, `record_unreadable` with `detail`, none of them with a line.
    *   **Pages.** `from` is the index of the first entry of the page, from 0, and `next` that of the entry after it, or null when the target has no further line now.
        Only the lines of this run and target count, so other lines in the record move no index.
        [check_library.md](check_library.md), "Changes to the gateway's check flow", gives the size of a page and the reason why a new check raises no limit ("Results in pages").
    *   A record write that fails in `fix_plan` gives `record_failed`, and the gateway runs no further read or check.
        A write that fails in a run ends the run with no end line.
*   **`report`.** `{"op":"report"}` gives the current state of every target of the scope file, in file order, and `{"op":"report","target":<name>}` that of one, by an operator or an approver.
    A `target` that is not a string is `malformed_request`.
    `scope_file_invalid` and `not_in_scope` are refused as for `scope_check`, each with one `refusal` line.
    Otherwise it writes no record line and connects to no target.
    The current state of a target is the set of its lines in the latest run of `check` with a `complete` line that lists it with the profile that the scope file gives it ([check_library.md](check_library.md), "Changes to the gateway's check flow"), so the lines of `retest`, of `fix_plan`, of a run with no `complete` line and of a run with another profile do not count.
    When `hosts` of the run's `started` line has another host, port or host key for the target than the scope file, or the line has no `hosts`, no complete run counts for the target: the same name can then be another machine.
    The gateway holds the writer lock only to take an `evidence::Snapshot`, which fixes the end of the record, and reads the lines up to that end without the lock.
    So a long read delays no record line, such as that of `stop`.
    The answer is `{"ok":true,"targets":[{"target","profile","corr","time","no_checks","by_area","by_exposure","findings"}...],"exit","fingerprint"}`.
    `time` is that of the `complete` line.
    `no_checks` is null, or `{"state","reason"}` of the gate line or the target line, or `not_checked` with `no_complete_run`.
    When no complete run counts for the target, `profile`, `corr` and `time` are null.
    `checks_without_rule` is there as in `status`.
    `left_out` holds `{"check","folders","more"}` for each clean check of the profile whose scan left out folders, and is missing when there is none.
    `by_area` and `by_exposure` hold, for each area and exposure with a line, the counts `clean`, `finding`, `check_failed` and `not_checked`.
    A line with the profile `requirement` is in no count and not in `findings`.
    `findings` holds `{"check","rank","items"}` for each finding, with `items` the number of its items, by rank and then check id.
    The rank is 1 for the exposure `initial-access`, 2 for `privilege-escalation`, 3 for `detection` and 4 for `hardening`.
    A check id that the built-in library lacks has area and exposure `unknown` and rank 5.
    `exit` is 0 when every line of every target in the answer counts as accepted ([check_library.md](check_library.md), "Exit codes"), and a target with `no_checks` gives 1.
    A record that cannot be read, or another record at the path, is `record_unreadable` with `detail` and no line.
*   **`fix_plan`.** `{"op":"fix_plan","target":<name>,"check":<check id>,"argument":<argument or null>}`, by an operator or an approver.
    A request can leave `argument` out.
    The gateway reads the configuration file: TOML of at most 64 KiB with `guard_delay_seconds` (30 to 3600) and `plan_expiry_seconds` (1 to 604800), both required.
    `check_deadline_seconds` (60 to 3600, default 900) is allowed and checked, and `check` and `retest` use it ([check_library.md](check_library.md), "Configuration file").
    The table `[advisories]` is allowed and checked too ([check_library_advisories.md](check_library_advisories.md), "The `[advisories]` table").
    `record_dir` and `record_file_bytes` are allowed and ignored, and any other key makes the file invalid.
    Every line has component `gateway`, and every line of a plan has `corr` the plan id once the plan id exists:
    *   Refusals, each one `refusal` line, in this order, before any connection: `stopped` (the gateway is stopped), `config_invalid` (with the error in `detail`), `scope_file_invalid`, `not_in_scope`, `unknown_check` (no built-in check with that id), `argument_not_in_file` (no item of the check can have the argument as its key, or, for a null argument, the check has no item of a read that takes no argument), then, only for a check whose fix the helper performs, `target_busy` (the target has a plan that is pending and not expired, running, in plan state `reverse_failed`, or ended `unknown`, or another `fix_plan` of the target runs).
        The target is then reserved under the lock of the plan table, so two concurrent `fix_plan` of one target cannot both pass.
        `plan_id_failed` refuses a plan id that `/dev/urandom` cannot give.
        The argument of a finding is the `key` of its item ("The checks"): the words of the read's argument, the line of a `has_line` comparison, or field 1 of the matching line of an `any_line` comparison, such as a keyword of `sshd_match_keywords`, a service of `active_units` or the firewall manager of `firewall_input`.
        For `duplicate_field`, it is the value that the lines share.
        For `any_line` on `unit`, it is the unit, on `file_meta` the path id, and on `listening_ports` it is `<protocol>/<port>`.
        It is null for the item that has the fact's name as its key.
        So the argument of `ssh-match-overrides` is the keyword, such as `permitrootlogin`, and a null argument is `argument_not_in_file`.
        `Check::can_have_item` in `crates/checks` holds the rule.
        Before the connection, the gateway checks only that a service name or a socket has its form.
        A service or a socket with no item gives `not_a_finding`.
    *   The gateway runs the gate and the one check on the target as `check` does, with no lock held, and writes the same lines with action `fix_plan`.
        For a reversible check, when the line is a `finding` with an item for the argument, `Check::plan` gives the plan of that item, the plan is pending, and the check line's `outputs` gain `plan`: `{"plan_id","check","argument","step","params","reachability_affecting","guard_delay","health":[{"health","argument"}...],"expires"}`.
        The plan id is `p` and 16 lower-case hex digits from 8 bytes of `/dev/urandom`.
        `guard_delay` is the configured value for a reachability-affecting step and null for `account_lock`.
        `expires` is RFC 3339 UTC.
        The response is `{"ok":true,"plan":{...},"found_at":<UTC time>,"declined_before":<null or object>,"lines":[...],"fingerprint":<fp>}`, with `lines` in the form of `check`.
        `found_at` is the time at which the gateway made the plan, and the record does not hold it.
    *   A human-only check, and a reversible check whose step type the helper does not perform yet, such as `sshd_set`, gets no reservation, no `target_busy` and no plan id, because its finding does not become a plan.
        Its check line has `corr` null.
        When the line is a `finding` with an item for the argument, the gateway writes one `refusal` line with `not_reversible` and the advice in `detail`, and the response is `{"ok":false,"error":"not_reversible","detail":<advice>,"lines":[...],"fingerprint":<fp of the refusal line>}`, with `lines` in the form of the results of `status`.
        For a step type that the helper does not perform yet, the error and the reason of the line are `fix_not_yet_available`, in the same form.
        The advice is `<item key> <item fields>: <advice of the check>`.
        Every item with the key of the argument counts, such as two services on one port: they are joined with `; `, at most 20 of them, then `and <n> more`.
        For `package-below-fixed`, that is the package and its installed version, then the advice of `packages.toml`, which names the fixed version of each distribution (CUJ 4).
        A check line with state `finding` of a human-only check opens a pair for `retest` ("Re-test"), as a `check` line does.
        So does one of a reversible check whose step type the helper does not perform yet.
    *   When a check whose fix the helper performs gives a `finding` with an item for the argument and no plan can be made, the gateway writes the check line with `corr` null, then one `refusal` line, and the target is free.
        The response has the reason and `lines`.
        The reasons are `argument_not_in_file` for an argument that the step refuses and `plan_id_failed` for a plan block that cannot be made.
    *   Otherwise (a gate refusal, a failed gate, a check of another distribution, or a line with no finding item for the argument), no plan exists, the target is free, and the response is `{"ok":false,"error":"not_a_finding","lines":[...],"fingerprint":<fp>}`.
        For a check of another distribution, `lines` holds the target line of `check`.
        A `fix_plan` of `boot-os-supported` gives only the line of that check.
    *   A `stop` that arrives while the gate and the check run makes the gateway keep no plan: the insert of the plan checks the stop flag under the lock of the plan table, and the gateway writes a `refusal` line with `stopped` and `corr` the plan id.
    *   Plans live in memory in the gateway.
        A restart loses them, except the plans that recovery keeps in plan state `unknown` or `reverse_failed` ("Record", "Unfinished actions").
*   **`plan_show`.** `{"op":"plan_show","plan_id":<id>}`, by an operator or an approver, gives the plan block, `block_sha256`, `found_at`, `declined_before`, the plan state and values for the fix card of a plan, and writes no record line.
    The plan state is `pending`, `running`, `declining`, `declined` or one of the five end states.
    `declined_before` is the last decline of another plan for the same target, check and argument, on a machine with the same host key: `plan_id`, `at`, `by` and `reason`.
    It comes from the record ("Record", "Declines").
    A plan that recovery kept has its block when its `intent` line holds one, and is `unknown` or `reverse_failed`.
    Without a block it is `unknown_plan`, as a plan id that the gateway does not hold.
    `fix_plan` builds the block and adds `block` and `block_sha256` to the plan ([check_library.md](check_library.md), "Approver-signed plans").
*   **`fix_approve`.** `{"op":"fix_approve","plan_id":<id>,"signature":<armored SSHSIG>}`, by an approver only.
    Refusals, each one `refusal` line with `corr` the plan id: `stopped`, `signature_missing`, `unknown_plan`, `plan_not_pending`, `plan_expired` (the plan is removed and the target is free), then the signature checks of [check_library.md](check_library.md), "Approver-signed plans": `approvers_file_invalid`, `key_unknown` or `signature_invalid`, `key_revoked` and `key_not_yours`, then `scope_file_invalid`, `not_in_scope` and `read_key_invalid`.
    These come before any target call.
    The plan checks are made under the lock, the others with no lock held.
    Then, for a plan with a health check that compares the target before and after the step, the gateway checks that fewer than 8 plans run (`executor_busy`) and reads the state of the target, for at most 110 seconds.
    A fact that cannot be read is the refusal `read_failed`, with the fact and the cause in `detail`: nothing goes to the executor, and the plan stays pending.
    Only then does the plan move from pending to running, under the lock.
    The move can refuse after the read, because the plan can expire, start or meet a stop meanwhile.
    The move checks again that the plan is pending and not expired, then that the gateway is not stopped (`stopped`), then that fewer than 8 plans run (`executor_busy`), so a refusal leaves the plan pending.
    Each run holds at most one executor connection at a time, so the gateway itself holds at most the 8 that the executor serves.
    An executor that hangs can still count a connection that the gateway closed at its deadline, and then answers a later request with `busy`.
    Then, in this order:
    1.  An `approval` line, action `fix_approve`, `outputs` the plan with the signer's `key_id`, `key_fingerprint` and `signature`.
        When the gateway read the state before the step, the plan holds it as `before`, in this line and in each later `intent` line of the plan.
        An `intent` line, action `apply`, `outputs` the plan.
        When either write fails, the response is `record_failed`, the plan is pending again, and nothing goes to the executor ("Write order").
    2.  `apply` to the executor with the plan's step, words and guard delay, its block and the signature.
        The plan keeps the guard delay of its `fix_plan`, so an edit of the configuration file after the plan does not change it.
    3.  After an `ok` apply, the health checks of the step type, in order, `ssh_reconnect` with its 20 seconds and `tcp_connect` with its 10, on the scope's target with the read key.
        The checks that compare the target take at most 120 seconds together: a wait of 10, one batch of 30 and the connections to the ports, 80.
        They stop at the first that fails.
        When all pass, `confirm` for a plan with a guard delay, then an `outcome` line, action `apply`, state `applied`, or `unknown` when `confirm` fails.
        When one fails, an `outcome` line, action `apply`, state `failed`, an `intent` line, action `reverse`, `reverse` to the executor and an `outcome` line, action `reverse`.
        The reverse runs even when its intent write fails, and no `confirm` goes out.
        So the guard timer of a plan with a guard delay is still armed, and a reverse that the state map gives `failed` is written `unknown` instead, with plan state `unknown` (CUJ 3).
    4.  An apply that is not `ok` writes one `outcome` line, action `apply`, with its state, and runs no health check, no `confirm` and no `reverse`.
        Before that line, the gateway settles the plan when the executor answered that the target is not changed, or when the reply was lost.
    *   Settlement of a failed apply.
        A copy of the `apply` can still be on its way, or be kept by a compromised executor, and it can run until its block is used up or expired.
        So the plan ends `failed` only by the rule of "Unfinished actions", with the same steps: the gate, the check of the key, `cancel`, `nonce` and `pending` (`settle` in `recover.rs`).
        Everything else ends `unknown`, which keeps the target busy.
        No reason of the executor is an exception, because a compromised executor can give any reason.
        A reply is lost when the write of the request began and failed, or when no response of the right form came back.
        The `apply` can then still run on the target, and `held` or `pending` shows it.
        When the gateway had no connection to the executor (a failed connect), or a stop came before the apply, the plan ends `failed` with no `cancel` and no read: the executor does not have the block, and a `cancel` is then the first request to give it.
        The settlement is about the machine that the `apply` was for.
        The gateway reads the scope file again, and when the entry of the target has another host, port or host key than at the approval, it connects to neither machine and sends no `cancel`.
        The plan then ends `unknown` with the reason `target_changed`.
        The recovery at a start does not make this comparison, because the record does not keep the address: it takes the entry that has the name then.
        `fix_settle` compares the host key only.
        `mode_failed_changed`, `plan_in_use`, `no_result` and a reason that the gateway does not know get no settlement and end `unknown`.
        The settlement has at most 270 seconds (`SETTLE_SECONDS`): 30 for the gate and for each read, and 180 for the `cancel`, the deadline of every request to the executor.
        That is longer than the executor works on one request.
        So the gateway never gives up a `cancel` that still holds a connection of the executor, and each plan keeps to one executor connection at a time.
        The connect is tried once, and the gateway does not settle the plan again by itself: `fix_reverse`, `fix_settle` or a later start does.
        The plan stays running and its target busy meanwhile, with no lock of the plan table held.
    *   State map of an executor response: `ok` gives `applied` or `reversed`.
        No connection to the executor socket, a refusal before the mode (`busy` included), `mode_failed` and `helper_refused` mean that the target is as before the request.
        They give `failed`, except that an apply that the executor answered so is `failed` or `unknown` as its settlement finds.
        A lost connection or a timeout after the request was sent, and a response of another form give `unknown` for `confirm` and `reverse`, and the result of the settlement for `apply`.
        `mode_failed_changed`, `plan_in_use`, `no_result` and another reason give `unknown`.
        The gateway writes one line for each request and reads one line of at most 64 KiB.
        For `apply`, it makes one attempt to connect ("Stop").
        For `confirm` and `reverse`, it tries again every 250 milliseconds while the backlog of the socket is full, until the deadline, because they end a change that is already on the target.
        Any other connect error, such as a missing socket, ends each of the three at once.
        One deadline of 180 seconds covers the connect, the write and the read together, so an executor that hangs or sends its answer one byte at a time cannot hold a plan in state running.
        The executor needs at most 122 seconds for a request: 30 for the gate with its connects, 90 for the mode, and 1 each for the close of the channel and of the session.
        The rest is margin for a busy machine.
        `EXECUTOR_SECONDS` in `crates/gateway/src/limits.rs` holds the deadline, and tests of the executor and of the command line hold their own times to it.
        The executor can still finish a request that has a connection and no whole answer at the deadline.
        So such a `confirm` or `reverse` gives `unknown`, never `failed`, and `fix_reverse`, `fix_settle` or a later start settles the plan.
        Such an `apply` gets the settlement above.
        A request that gets no connection sent nothing, also when the backlog stays full until the deadline.
        An `outcome` line's `outputs` hold `plan_id`, the executor responses and the health outputs.
        After a settlement, they also hold `nonce`, `cancel`, `pending` and `reason`, as a recovery line does, and no `recovered`.
        The apply outcome of `plan_in_use` also holds `reason` `plan_in_use`: the plan ends `unknown` and keeps the target busy until `fix_reverse`, `fix_settle` or a later start settles it.
        The `fix_approve` response holds `reason` `plan_in_use` too.
        When the other run's step failed and was restored, the plan's `reverse` exits 1, the plan stays `unknown`, and only `fix_settle` or a start of the gateway can settle it.
    *   The guard timer on the target starts with the apply, and the health checks and `confirm` can outlast a short guard delay.
        Then the target reverses the step by itself, `confirm` fails, and the plan ends `unknown`.
    *   Plan states at the end: `applied`, `reversed`, `failed` (the step is not applied, and no `apply` of the plan that the executor got can run later), `reverse_failed` (a reverse failed, no guard timer can reverse the step, the step is still applied, and its `outcome` line has action `reverse` and state `failed`) and `unknown`.
        `applied`, `reversed` and `failed` free the target.
        `reverse_failed` keeps it busy and the plan reversible by `fix_reverse`.
        `unknown` keeps it busy until `fix_reverse`, `fix_settle` or a later start settles it (`recover.rs`).
        A `fix_settle` or a start that cannot prove that the plan's block is used up or expired leaves the plan `unknown` ("Unfinished actions").
    *   The response is `{"ok":true,"plan_id","target","state":<plan state>,"health":[...],"fingerprint"}`, with only the health checks that ran.
        When a write after the intent fails, the flow finishes and the response is `{"ok":false,"error":"record_failed","plan_id","state":<plan state>}`.
        Both have three more fields when the plan ended `unknown`, each left out when it has no value.
        `reason` is `plan_in_use` or the reason of the settlement.
        `cancel_error` is the `error` of the settlement's `cancel`, or `bad_response` when an answer that is not `ok` has no error in the form of a reason.
        `wait_until` is the plan's `not-after` plus 5 minutes and 1 second, the first second at which a `fix_settle` or a start takes the block as expired, and every `unknown` end has it.
        The command line makes its advice from them.
*   **`fix_decline`.** `{"op":"fix_decline","plan_id":<id>,"reason":<text or null>,"commands_sha256":<hex>}`, by an approver only, also while the gateway is stopped, because it starts nothing.
    Refusals, each one `refusal` line with `corr` the plan id: `unknown_plan`, `plan_expired` (the plan is removed and the target is free) and `plan_not_pending`.
    A reason of another form ([limits.rs](../../crates/gateway/src/limits.rs), `valid_reason`) or a digest of another form is `malformed_request`.
    *   One hold of the lock of the plan table checks that the plan is pending and moves it to `declining`.
        `fix_approve` moves a plan to running under the same lock, so only one of the two gets the plan.
    *   Then the gateway writes one `decline` line, `outputs` the plan and `commands_sha256`.
        The target stays busy during the write.
        After it, the plan is `declined`, no move leaves that state, and the target is free.
        When the write fails, the plan is pending again and the response is `record_failed`.
    *   Nothing goes to the executor.
        A pending plan was never sent, so there is nothing to `cancel` on the target.
        A `cancel` is then the first request that gives the executor the signed block, and a compromised executor can apply it.
    *   The request has no signature, because a signature over the block is an approval.
        The role of the caller decides.
    *   After a restart, the plan is `unknown_plan`: recovery restores no plan from a `decline` line.
    *   The response is `{"ok":true,"plan_id","target","state":"declined","fingerprint"}`.
*   **`fix_reverse`.** `{"op":"fix_reverse","plan_id":<id>}`, by an approver only.
    Refusals, with `corr` the plan id: `unknown_plan`, `plan_not_applied` (the plan is not `applied`, `reverse_failed` or `unknown`, which includes a running plan), `target_busy` (another plan of the target is pending, declining or running), `scope_file_invalid`, `not_in_scope` and `executor_busy`.
    The plan then moves to running under the lock, which checks its state again and that fewer than 8 plans run (`executor_busy`).
    Then an `intent` line, action `reverse` (the reverse runs even when this write fails), `reverse` to the executor and an `outcome` line, action `reverse`, with the state map above.
    The plan ends `reversed`, `reverse_failed` or `unknown`.
    The response is the one of `fix_approve` without `health`, `reason`, `cancel_error` and `wait_until`.
    A plan in state `unknown` can be reversed, because its apply intent authorises the reverse ("Write order"), and without it a target whose plan ended `unknown` with a saved state and no timer (`account_lock`) stays busy for good.
    Such a plan can also have no saved state on the target (a lost reply to an `apply` that never ran, or a failed `confirm` that the timer then reversed), and the helper's `reverse` then exits 1, which the executor reports as `mode_failed`.
    So a reverse of a plan in state `unknown` that changes nothing ends `unknown` (outcome state `unknown`), as a reverse with the timer armed does, and not `reverse_failed`.
    A `fix_settle` or a later start settles it, once the plan's block can never run again ("Unfinished actions").
*   **`fix_settle`.** `{"op":"fix_settle","target":<name>}`, by an operator or an approver, takes the steps of "Unfinished actions" for every plan of one target in state `unknown`, while the gateway runs.
    A person starts each attempt, after they repaired the cause.
    It sends the executor only `cancel`, which takes a permission away, so an operator can run it.
    It never sends `apply`, `confirm` or `reverse`.
    A plan in state `reverse_failed` is not for it, because its step is known to be applied.
    *   The claim.
        Under the lock of the plan table, in this order: a running plan of the target is `target_busy`, a target with no `unknown` plan has nothing to settle, a `fix_plan` that runs or a pending plan that is not expired is `target_busy`, a wait that is not over is `settle_wait`, and 8 running plans are `executor_busy`.
        Else every `unknown` plan of the target moves to running.
        So no plan is settled twice, and no `fix_reverse` of the target runs beside the settlement.
        After an error or a panic, each plan that got no end is `unknown` again.
    *   The source is the record, because the plan table holds neither the approver's signature nor the action to settle.
        The gateway reads the whole record, as at a start, and settles only the plans that it claimed.
        A failed write can leave the record behind the table: when both lines of a `fix_reverse` failed to write, the record shows the plan as closed or with a failed reverse, and the table has it as `unknown`.
        Such a plan is settled as a reverse.
        When the record shows it as closed, there is no signature, so no `cancel` goes out and `nonce` and `pending` decide.
    *   Another machine under the same name.
        The gateway compares the host key of each claimed plan's block with the one that the scope entry pins.
        A plan with another key stays `unknown` with the reason `target_changed`: the gateway reads nothing from the target for it and sends no `cancel`.
        A block that does not parse, such as one of an earlier version, has no key to compare, so its plan takes the steps on the machine that has the name now, as at a start.
        The gateway takes the steps for the other plans, so a plan of an earlier machine does not hold back a plan of the current one.
        A new address with the same key is the same machine.
        A machine that was installed again with a new host key needs the recovery at a start, once the plan's block expired.
    *   The line.
        Each claimed plan gets one `outcome` line, as at a start, with the caller and the request in `inputs`.
        The plan leaves running only after its line is written.
        When the write fails, the plan is `unknown` and the answer is `record_failed`, so the target is never free without a line.
        A record that cannot be read ends the attempt with one `refusal` line, `record_unreadable`, with the target and with `corr` null.
    *   A repeated request cannot fill the record.
        After an attempt that left a plan `unknown`, the next one on the target waits 10 seconds, then 20, 40, 80, 160 and 300, and 300 from then on, by a clock that nobody can set.
        A target gets at most 7 attempts in the first 610 seconds, at most 292 in the first day and 288 in each later day.
        `target_busy`, `settle_wait` and `executor_busy` contact nothing, write no line, have no `fingerprint` and make no wait longer.
        The gateway counts them, and the first line that the next attempt writes has the count as `outputs.refused_before`.
        The wait and the count go when the target has no `unknown` and no running plan any more, so a later plan meets neither.
        A count that no line got by then, or by the end of the gateway, is lost.
        So a line with no `refused_before` does not show that no request was refused.
    *   Nothing to settle.
        The answer has an empty list of plans and writes no line.
        A plan in state `reverse_failed` still keeps the target busy, so every accepted answer names these plans in `reverse_failed` when there are any.
        When neither the plan table nor the scope file has the target, the answer is the refusal `not_in_scope`, so a mistyped name does not look like a free target.
        `scope_file_invalid` is the refusal when the scope file cannot be read there.
    *   The response is `{"ok":true,"target","plans":[{"plan_id","state"}],"fingerprint"}`, and a plan that stays `unknown` has the three more fields of `fix_approve`.
        It also has `listed` true when `pending` lists it: another `fix_settle` does not end such a plan until a `fix_reverse` or the timer takes it off the list.
        `record_failed` has `target` and `plans` too, and `settle_wait` has `next_try`, a UTC time.
*   **Stop.** `seawall stop` makes the gateway refuse new plans and finish no further steps of running ones, and stops a run of `check` and a run of `retest` before their next target.
    `seawall resume`, by an approver, clears it.
    The gateway operations are `{"op":"stop"}` (operator and approver) and `{"op":"resume"}` (approver only), with no field:
    *   Each writes one `control` line, action `stop` or `resume`, `target` and `corr` null, `outputs` `{"stopped":<bool after the request>,"was_stopped":<bool before>}`, then sets the flag.
        One lock only for control is held from the write of the line through the change of the flag, so two concurrent requests cannot write their lines in one order and set the flag in the other.
        A `stop` of a stopped gateway and a `resume` of a running one are answered `ok` and recorded.
        The response is `{"ok":true,"stopped":<bool>,"fingerprint"}`.
        A failed write is `record_failed` and does not change the flag.
    *   The flag lives in the plan table, under its lock.
        While it is set, `fix_plan` and `fix_approve` are refused with `stopped`, the first refusal of each.
        The move of a plan to running and the insert of a new plan check the flag again under the lock, so no pending plan is made and no plan starts while stopped.
        `fix_decline` is not refused, because it starts nothing.
        `fix_reverse` is not refused, and a running plan still runs its reverse after a failed health check: a reverse restores a state in which the tool was connected ("The helper"), which is what a stop is for.
        `scope_check`, `check` and `retest` change nothing and are not refused.
        A `stop` also sets the stop request of each run of `check` or `retest` that is going: the run reads it before each target, so the target in progress ends first, within its deadline, and the run then writes its `run` line `stopped`.
        A `check` or `retest` after the stop starts a new run.
    *   A stop also ends the running run of `discover` or `domain_daily` and the waiting `domain_daily` at once, and both operations are refused with `stopped` until the `resume`.
        `domain_add` and `domain_prove` are not refused ([domain_assessment.md](domain_assessment.md), "Runs").
    *   `fix_approve` reads the flag before it sends `apply`, before each health check and before `confirm`.
        Before `apply`, nothing goes to the executor: one `outcome` line, action `apply`, state `failed`, `outputs.stopped` true, and the plan ends `failed`.
        After an `ok` apply, no further health check and no `confirm`: one `outcome` line, action `apply`, state `unknown`, `outputs.stopped` true, with the health checks that ran.
        With a guard delay, the timer on the target reverses the step.
        The plan ends `unknown`, its target stays busy, and an approver can reverse it after `resume`.
    *   A stop holds back every change that is not sent yet.
        The executor does not know the flag, so it makes one attempt to connect for `apply` and never tries that connection again.
        When the attempt fails, nothing was sent and the target is as before.
        The plan is then settled as after any failed apply.
        So no change reaches the target from a later attempt, after a stop.
        An `apply` that the executor already has when the stop comes can still run when its one attempt opens.
        `confirm` and `reverse` connect again: they end a change that is already on the target.
        For the same reason, the gateway tries a `confirm` or a `reverse` again at a full backlog of the executor's socket, and never an `apply`.
        A `confirm` that already waits there when the stop comes is still sent.
        A stop does not hold back a `cancel`, neither the one of a settlement nor that of the recovery of a gateway that starts stopped, and it does not refuse a `fix_settle`: a `cancel` only takes a permission away.
    *   The stop lasts over a restart, because the packaged unit restarts on failure: at start, the last `control` line of the record decides whether the gateway starts stopped.
        No other file holds the state.
*   **One plan per target at a time.** The gateway refuses a second.

### Threat model

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The operator's account | View findings and create plans. Have an `unknown` plan settled, which can use up its signed block and free the target. Hold its own connections to the gateway. With five more operator accounts, hold all places of the operators | Approve or decline, unless the account is also an approver. Apply or reverse a step through `fix_settle`. Take the places of the approvers |
| A user of the machine without a role | Get refusals. Make the gateway write at most 5 short record lines in a minute, together with all other users without a role. Hold the 8 places of the users without a role. With many user ids, keep out an operator or an approver whom the gateway has not seen with a role | Run an operation. Take the places of operators and approvers whom the gateway has seen. Put text of a request into the record |
| The gateway service | Read facts from targets. Build the plan blocks that approvers sign. Send a plan that an approver signed to the executor. Stop writing the record | Apply a plan that no approver signed, or change a signed one, because it holds no approver key. Run anything on a target except the helper's modes. Rewrite the record before the last fingerprint stored off the machine |
| The executor service | Apply a plan that an approver signed, once, before its `not-after` time. Confirm or reverse an applied plan | Apply an unsigned or altered plan, replay a signed one, or use it on another target. Run arbitrary commands on a target |
| The whole machine | All of the above. When an approver signs on this machine with a key file, steal the file and its passphrase, then sign any plan. When an approver signs here with a hardware key, show one plan's card and pass another block to the key. Each touch then signs a plan of the attacker's choice | Sign a plan when approvers read and sign its block off the machine. Steal a hardware key. Run arbitrary commands on a target, unless the helper has a flaw |
| Software that runs as the approver, such as an agent in the approver's account | With a key file, open a terminal, catch the passphrase or sign with other tools, then sign any plan. With a hardware key, give it another plan at a touch | Sign with a hardware key that nobody touches. Sign a plan when the approver signs on another, clean machine |
| An approver's key, with its passphrase | Sign any plan for every target where the key is enrolled, until a person removes its line there | Reach a target without the gateway's and the executor's keys. Apply a step outside the helper's step types |
| An area file of the check library in a merged pull request | Name a step that approvers then sign. Turn a finding into a false clean through a wrong comparison | Reach a target without the helper's rules and an approver's signature |
| The helper has a flaw | Possibly run commands as root on that target, when the flaw is in the SSH fix, the account fix or a read that needs root. In the firewall fix, do what the firewall reader can do, keep a firewall rule or remove its undo, and hold up the other fixes. In the file reader or the SSH reader, read nearly every file. In the firewall reader, change or delete every firewall rule, change the network addresses, the interfaces and the routes, and read and change the settings of WireGuard with its private keys. In the check service, show each file that the readers give out | With a flaw in the check service or a reader only, change a file of the target or gain more rights ([docs/threat-model.md](../threat-model.md) has the table) |
| A website that the person visits, or a foreign name that points to 127.0.0.1 | Send a request to the page of `seawall web` | Read an answer or use the session |
| A target that an attacker controls, through the text that a check brings to the page | Show the person any text as the name of a finding or as a value that was read | Run a script, add a link, load a file, or turn the direction of the text on the page |
| Another user of the tool's machine, while a person has the page open | Make the page slow by connecting without a pause. Before Linux 6.9, stop it for as long as one program holds the lock of the user check. On macOS, use the code before the person does, and take every place of the page, which also holds back the warning about a second use | On Linux, get more than a refusal or take a place. Elsewhere, use the code without a warning when the person's own try reaches the page |
| Another user of the computer with the browser, through an SSH tunnel | The same as on macOS. Get the code, when this user holds the port before a tunnel that does not end on a taken port. Take the port when the tunnel ends before the program, and get a key that still works from an open tab, with no warning. The key works until the person stops the program or asks for a new address | Use the code without a warning when the person's own try reaches the page, or hold the port when the tunnel is started as `docs/page.md` says |

The remaining harm from a compromised machine is denial of service on targets.
An attacker with the executor can undo signed changes or hold them back, and the gateway can lie about facts.
The operator undoes the changes with their own access.
An executor that hangs or is taken over can hold one call of the gateway for 180 seconds.
After a `confirm` or a `reverse`, the plan then ends `unknown`.
After an `apply`, it ends `unknown` unless the target shows that the signed plan can no longer run.
The target of an `unknown` plan stays busy until `fix_reverse`, `fix_settle` or a later start of the gateway settles it.
When an approver signs on the machine, the attacker can also get its own plans signed.
A hardware key there stops only the theft of the key.

[docs/threat-model.md](../threat-model.md) gives the operator this model with the trust boundaries and the limits that the range runs found.

### Record

*   **Line format.** UTF-8.
    One JSON object per line with these keys in this order: `v`, `installation`, `seq`, `time`, `corr`, `kind`, `component`, `target`, `action`, `inputs`, `outputs`, `state`, `prev`.
    No whitespace between tokens.
    Lines end with one line feed.
*   **Fingerprint.** `prev` is the SHA-256, in lower-case hexadecimal, of the previous line without its line feed.
    The first line uses 64 zeros.
    A new file's first line continues from the last line of the previous file.
*   **Kinds and states.**

| Kind | Written when | States |
| --- | --- | --- |
| `check` | A check ran | `finding`, `clean`, `not_checked`, `check_failed` |
| `intent` | Before an apply or reverse starts | none |
| `outcome` | After it ends | `applied`, `reversed`, `failed`, `unknown` |
| `refusal` | The gateway or helper refused a request, or a minute of counted requests without a role, of closed connections or of both ended | none. The reason is in `outputs`, and `counted` in the line of a count |
| `approval` | An approver approved a plan | none |
| `decline` | An approver declined a pending plan | none |
| `placed`, `removed` | A saved state or timer was created or removed on a target | none |
| `control` | An operator or an approver stopped the gateway, or an approver resumed it | none |

*   **Fix lines.** The `intent` and `outcome` lines of a fix have action `apply` or `reverse`, the `approval` line has action `fix_approve`, the `decline` line has action `fix_decline`, and all of them, with the `check` line of the plan, have `corr` the plan id.
*   **Declines.** The gateway folds the `decline` lines into a memory of declined findings, at start and after each line that it writes (`crates/gateway/src/declines.rs`).
    The memory serves texts only: whether a plan can run depends on the plan table alone.
    It gives `declined_before`.
    It also adds `not_changed_by_seawall` to a `check` line that shows a declined finding gone, with the time since when.
    Only the lines of the runs `check` and `retest` get it, so a `clean` line of `fix_plan` starts no time.
    A `clean` line shows that.
    A `finding` line shows it for a missing item, and only when no read of the check failed, because a value that broke off can hide an item.
    A value that the check cannot use (`unexpected_value`) is a failed read too, also when the target sent it without an error, so `Evaluation::read_failed` of the library decides this and not the `read_reason` of the results.
    Neither line shows it for a file that the `scan` left out ([check_library.md](check_library.md), "The scan").
    The host key of the target must be the one in the declined block.
    An `intent` line of the same step with the same first word on the target ends the `not_changed_by_seawall` entries of the finding, because Seawall can then have changed that setting.
    `declined_before` still gives the decline, because the `intent` line comes before the step, which can fail with nothing changed.
    The state of a check line never depends on a decline.
*   **Write order.** An intent is written and flushed to disk before the action starts.
    If that write fails, the action does not start.
    An apply intent also authorises the reverse of that plan, so a later write failure cannot block a reverse.
*   **One record.** The gateway writes a line only to the record that its state comes from.
    The writer keeps the record folder and the last file open from the start until the gateway exits.
    Before each line, it compares the device and inode numbers of both with those at the path, and the length of the file with the length after its last line.
    When one differs, or the folder is missing, the operation answers `record_failed` and nothing is written.
    The same holds when another program made the next record file, and the gateway goes on without a restart once that file is out of the folder.
    The gateway looks for that file last, because a second writer that changed the last file can have made the next one with lines of the record.
    The line goes through the open handles, and a new file is created relative to the open folder, so a swap after the comparison cannot redirect a line.
    The original folder at the path again is enough for the next request.
    A copy has other numbers, so the gateway works on it only after a restart: `gateway.lock` does not cover a copy.
    A restart needs the complete record at the path, because the state comes from the record alone.
    A start with a missing or empty folder begins a new record, without the stop state, the approved check files, the taken ids, the domain tokens and the unfinished actions.
    The length shows an older copy that was written over the files, because the inode numbers stay in that case.
    An edit that keeps the length is a matter for the chain and the verifier.
    A failed append is taken back at once, or else before the next line or read, so the state in memory agrees with the record.
    The gateway reads the state of the check files and of the domains from the record again only after a panic with the lock of that state held.
    A read for `status`, `report`, `retest` or `fix_settle` starts with the same comparison, and it must end at the writer's last line.
    When the take-back fails, as on a file system that turned read-only, a read still goes on if the record has no byte after that line.
*   **Unfinished actions.** At start, the gateway finds each intent with no outcome, uses up the signed block of the plan unless its key is revoked, asks the helper for `nonce` and `pending` on that target, writes an outcome from what it finds or `unknown` if it cannot tell, and refuses new plans for that target while the outcome is `unknown`.
    `crates/gateway/src/recover.rs` does it, and settles one plan with the same steps and the same rule after a failed `apply` of the running gateway (`fix_approve`, "Settlement of a failed apply"), and every `unknown` plan of a target for `fix_settle`:
    *   Start order.
        Open the record folder, take the lock on `gateway.lock` through that handle, open the writer on the same handle with the last file open for writing, read the whole record once with `evidence::read_chain` (`crates/gateway/src/startup.rs`, which also takes the approved check files, the taken ids and the imports of security data from it), set the stop state, run the recovery and write its lines, then bind the socket.
        The read must end at the writer's last line, or else another record came to the path and the start ends with code 1.
        No request runs before recovery ends.
        A record that cannot be read (also a broken chain or a malformed line), or a recovery line that cannot be written, ends the start with code 1 and `seawall-gatewayd: cannot read the record: <error>` or the error of the write: a gateway that starts anyway forgets the unfinished actions.
        systemd restarts it every 5 seconds, and it fails again until a person acts.
        The way back: run `seawall evidence verify` to find the damaged line, move the damaged record folder aside (keep it, and anchor it first when it can still be anchored), check each target's `pending` by hand, and start the gateway on a new record folder.
    *   The domains.
        The same read gives the state of each domain from the `proof` lines, and a `proof` line that the gateway does not know ends the start with code 1.
        Each run of `discover` or `domain_daily` with no `outcome` line gets one with state `unknown`, before recovery asks any target.
        It blocks nothing and does not start again ([domain_assessment.md](domain_assessment.md), "Runs").
    *   The unsettled plans.
        Recovery groups the fix lines (kinds `intent` and `outcome`, actions `apply` and `reverse`) by `corr`, the plan id.
        A plan is unsettled when its last fix line is an `intent` (an interrupted apply, confirm or reverse: `confirm` runs between the apply intent and its outcome, so it has no intent of its own) or an `outcome` with state `unknown`.
        The action of that last line is the action to resolve.
        A plan whose last fix line is an `outcome` apply `failed` whose `outputs.apply` is an executor response with `ok` true is unsettled too, with action `reverse`: a health check failed, and the gateway stopped before the reverse intent, or both reverse lines failed to write.
        An `outcome` apply `failed` with no `ok` apply (a failed apply that the gateway settled, one that the executor never got, or a stop before the apply) is settled.
        An `intent` that a later `intent` of the same plan follows is not resolved again.
    *   The map.
        For each target with an unsettled plan or a plan that ended `reverse_failed`, one target after the other, the gateway takes these steps:
        1.  The gate of `scope_check` as `seawall-read`.
            When it fails, every plan of the target stays open and nothing goes to the executor.
        2.  The request `cancel` to the executor for each plan with a block and a signature.
            The block is the one of the apply intent, and the signature the one of the last `approval` line before it.
            The request is left out once the block's `not-after` passed more than 5 minutes ago.
            It is also left out when `fix_approve` does not accept the key that signed the block: `key_revoked`, `key_unknown` (also for an approval with no signature), `signature_invalid` or `approvers_file_invalid`.
            A block that does not parse, such as one of an earlier version, gets no request, and `cancel` then holds the error `plan_malformed`.
            The gateway reads both approvers files again for each plan, and it does not check the owner of the key, because recovery has no caller and `fix_approve` checked it before the `apply`.
            A person who revokes a key wants nothing that it signed to run, and the `cancel` can be the first to give the block to the executor.
            The other steps do not change, so such a plan is settled when its `nonce` is `used`, or by the expiry below.
        3.  `inspect nonce` as `seawall-read` for each plan with a block.
        4.  One `inspect pending`, when a plan can be settled.
    *   When a plan is settled.
        An `apply` that the last gateway sent can still be on its way, so a `pending` without the plan proves nothing alone.
        A plan is settled only when `pending` does not list it and its block can never run again:
        *   `nonce` is `used`: the block is used, and no run of the helper holds the first lock.
        *   Or `nonce` is `unused` and the block's `not-after` passed more than 5 minutes ago by the gateway's clock.
            A plan with no block has no nonce, and its expiry decides alone.
        The outcome is then `failed` for an apply and `reversed` for a reverse.
        Everything else gives `unknown`: a plan that `pending` lists (a saved state, an armed timer or a name that a run left when it was cut off), `nonce` `held`, `unused` before that time, an invalid scope file, a target not in scope, an invalid read key, and a failed gate or read, also after the expiry.
        The answer to the `cancel` decides nothing, because a compromised executor can answer `ok` and keep the block.
    *   The line.
        Recovery writes one `outcome` line for each unsettled plan, action the action to resolve, `corr` the plan id, `inputs` `{"op":"recover"}` and `outputs` `{"plan_id","recovered":true,"nonce":<value or null>,"cancel":<response or null>,"pending":[<ids>] or null,"reason":<reason or null>}`.
        The reason is `block_not_used`, `write_lock_held` for `held`, `recovery_timeout`, or the reason of the gate or the read that failed.
        It is null for a settled plan and for one that `pending` lists.
        `cancel` is the executor's response, or `{"ok":false,"error":"<reason>","detail":<text or null>}` when the gateway did not accept the signing key or cannot read the block.
        The `cancel` has no line of its own.
    *   The message.
        After the last target and before the first `outcome` line of a fix, the gateway sends one message to standard error for all targets and plans, so a long recovery takes one place in the queue of the log.
        Each entry of the message is a line of its own, `seawall-gatewayd: recovery: <entry>`.
        Every reason that a target or a plan gets has an entry:
        *   A gate that stopped, also for a scope file that is not valid and for a target that is not in scope.
        *   A block that got no `cancel`, because the gateway did not accept its key, the approval has no signature or the block does not parse.
        *   A `cancel` that did not run.
        *   A read that failed, or a `nonce` with a value that the gateway does not know.
        *   A plan that stays open with `block_not_used`, `write_lock_held` or `recovery_timeout`, because its lines name no target (`no_target`), or because `pending` still lists it.
        *   At a start, a plan that is not kept, because the gateway cannot restore it from the record ("Restored plans").
            This entry comes in addition to the one that says why the plan stays open, and after the entries of all targets.

        An entry of a gate or a read names only the target, because a target normally has one open plan.
        An error of the scope file or of the approvers files has one entry of its own, and the entries of the targets and plans then give only the reason.
        These cases have no entry:
        *   A plan that is settled, because nobody has to act on it.
            An entry about its `cancel` stays in the message, because the `cancel` comes before the reads that settle the plan.
        *   A `cancel` that is left out because the block expired: the block can never run again, so there is nothing to use up.
        *   A `cancel` that is left out because the plan holds no block, or the block of another plan or target.
            There is no block of this plan to use up, and the entry that says why the plan stays open names the plan.

        Without any entry, there is no message.
        The control characters of an entry are escaped, and an entry over 40 KiB is cut and ends in ` (cut)`.
        The journal of systemd splits a line over 48 KiB (`LineMax=` in [journald.conf](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)), and the rest then has no prefix.
        The settlement of a failed apply and a `fix_settle` send the same entries, each at once, as a message `fix_approve: <entry>` or `fix_settle: <entry>`.
        A `fix_settle` also has an entry for each plan that stays open with `target_changed`, because the target has another host key.
        Its answer gives the person the reason of each plan that stays `unknown`, and the entries add the detail.
        SIGTERM or SIGINT during the recovery sends the message with what the gateway has so far, and the end waits at most 2 seconds for standard error, also when the recovery ends meanwhile.
        A gateway that is killed during the recovery logs none of them.
        The next start takes the same steps again.
        The detail of a failed read is text of the target, so it stands in quotes, with its own quotes and control characters escaped.
    *   Time limits.
        One target has at most 270 seconds: 30 for the gate and for each read, and 180 for a `cancel`, or what is left of the 270.
        These are the limits of the settlement of a failed apply, so a `cancel` has the deadline of every other request to the executor.
        When the time ends, the plans that are not settled stay open with `recovery_timeout`, and the next target starts.
        One deadline covers the connect, the write and the read of a `cancel`.
        The gateway starts right after the executor, whose socket can be missing for a moment.
        The executor sets the mode of the socket after it binds it, so the socket can also refuse the gateway for a moment.
        So the connect of a `cancel` is tried again every 250 milliseconds, for at most 10 seconds in one start, all targets together.
        That covers a missing socket, a refused connection, a full backlog and a denied permission, and no other error.
        Once connected, the request is sent once.
    *   Restored plans.
        A plan that recovery leaves `unknown` goes back into the plan table in plan state `unknown`, from the plan in the `outputs` of its apply intent and the line's `target`, with `expires` 0, because a plan in state `unknown` or `reverse_failed` never expires.
        So its target stays busy.
        A plan whose last fix line is an `outcome` reverse `failed` is settled by the same rule: when it cannot be settled, it goes back in plan state `reverse_failed` and no line is written.
        When it is settled, one `outcome` line, action `reverse`, state `reversed`, frees the target.
        A plan is not kept when its `outputs` do not parse, when they hold another plan id, or when its lines name no target.
        The outcome is still written, and the message of the recovery has a line for each such plan.
        Plans in other states are lost at a restart.
        Recovery sends the executor only the `cancel` requests, also when the gateway starts stopped.
        A `cancel` can give a compromised executor a signed block that it did not have ([docs/threat-model.md](../threat-model.md), "Limits").
    *   A plan that really ended `applied` but lost its outcome line (a crash after `confirm`, or a lost reply to a `confirm` that ran) keeps its saved state, because the state stays after `confirm` ("The helper").
        `pending` lists it at every start and for every `fix_settle`, so it stays `unknown` each time.
        The way out is `fix_reverse`, then a new `fix_plan` and `fix_approve`.
        A helper fact that tells an armed timer from a confirmed saved state is a follow-up.
*   **Secrets.** The tool handles no passwords.
    Key material never appears in `inputs` or `outputs`.
    Helper output is recorded as returned.
    The facts in the closed list contain no secrets.
*   **Tamper evidence.** Each command ends by printing the latest fingerprint.
    The last line of its output is `fingerprint: <fp>`, or `fingerprint: unknown` when the command did not learn it, and with `--json` the object has the key `fingerprint`, null when unknown.
    `seawall evidence anchor <file>` writes it to a file.
    The chain shows edits only against a fingerprint kept off the machine, and only if the operator keeps one.
*   **Following the record.** A program that only reads can check the files side by side and follow the record while the gateway writes it (`crates/evidence/src/follow.rs`).
    *   Side by side.
        Each file is read alone, which checks each line and each link inside the file.
        Then the first line of each file is compared with the end of the file before it.
        Together these are the checks of `verify_chain`, with the same error texts.
    *   New lines.
        A look for new lines reads only the complete new lines of the last file and of new files.
        A last line without its line feed is not a line yet.
        In a file before the last one, it is an error.
        The first line of the last file is compared with the end of the file before it also when it came after the last look, because the gateway makes a new file before it writes the line.
    *   Changed files.
        Each file has a stamp from its last read: device, inode, length and ctime.
        ctime counts and mtime does not, because an edit can put mtime back.
        A file that was replaced, a last file that is shorter than what was checked, an older file with another stamp, or fewer files mean that the whole record is read again.
        When the last file changed and has no new line, that file is read again and its checked lines must end as before, because a partial write that the gateway took back looks like this.
        That holds also when the file grew by half a line, so half a line does not hide an edit.
        When a new file appears, the file before it is checked once more as a whole.
        So an edit of an earlier line that came together with new lines is found then at the latest, and until then the states come from the lines as they were when they were checked.
        Something that does not fit is read once more after 100 ms.
    *   The last known line.
        After a read of the whole record, the last line that was checked before must still be there with the same fingerprint, or the reader reports lost lines.
        There is one exception, because the gateway takes back its newest line when the disk refuses it ("Write order").
        When the last known line is gone or is another line, and the line before it is the one that it followed, the reader gives a note and no alarm.
        That line before is settled from then on, and its loss is an alarm.
        So a person who can write to the record folder can remove one newest line and cause only a note.
        For this reason, new lines do not end the note.
        It stays as long as the reader runs, also after a new check of everything, because nothing else shows that loss.
        A later line that is taken back replaces it.
        The gateway can also take back a line while the whole record is read, and its next line can go into a file that was read already.
        So when a line does not fit during that read, and the stamp of a file that was read before it is another one, the read begins again and gives no alarm.
    *   Reading a part again.
        The reader keeps a mark every 256 lines, with the place in the file and the fingerprint before it.
        A part is read from the mark before it to the mark after it, and both ends must match.
        So each line that it gives is the line that was checked, also when somebody chained the lines again.
    *   Reading up to a break.
        A reader that began with the newest files can meet a later break first.
        So after a break, it reads the files from the first one on, stops at the first break, and keeps what fits before it.
        A missing file, or an entry that is no regular file, is a break too.
        The last line that fits is not proven: an edited line still fits the line before it, and only the line after it shows the edit.
    *   Limit.
        Newest lines that were cut before the reader started leave a whole chain, and only an anchor shows the loss.
*   **Format document.** [docs/evidence-schema.md](../evidence-schema.md) gives the format for a reviewer who has only the record, and how to run `scripts/verify_chain.py`.

### Re-test

A systemd timer runs `seawall retest`, which re-runs the checks behind closed findings, open findings that only a person can fix and open findings with a declined plan, and runs every check with `retest = "always"` on every target.
A finding is identified by check id and target.

*   **Closed finding.** A pair of target and check id is closed when the record holds a check line of the pair with state `finding` and, after it, either a check line of the pair with state `clean` or an `outcome` line, action `apply`, state `applied`, whose `corr` is the plan id in `outputs.plan.plan_id` of a check line of the pair.
    A check line of a pair is kind `check`, component `gateway`, action `check`, `fix_plan` or `retest`, a string `target` and a string `outputs.check`.
    Once a pair is closed, every later `retest` runs it, so a weakness that returns is reported at each run until it is closed again or its target leaves the scope file.
    A plan reversed after its apply leaves the pair closed, and the next run reports the finding again.
*   **Open finding that only a person can fix (CUJ 4).** A pair whose check id names a built-in check with no plan, that has a check line with state `finding` and whose latest check line is not `clean`.
    A check has no plan when it is `human-only` or when the helper does not perform its step type yet (`Check::no_plan`).
    `retest` runs the pair too, so the timer writes the `clean` line that closes a package finding once the version changes.
    An open finding whose step the helper performs is not run, except after a decline.
    A `check_failed` line after the finding keeps the pair in the set.
*   **Open finding with a declined plan.** A pair that has a check line with state `finding`, whose latest check line is not `clean`, and whose plan has a `decline` line.
    A person can make that change by hand, so `retest` runs the pair and writes the `clean` line.
*   **`always` check.** A check with `retest = "always"` ([check_library.md](check_library.md), "Check format") runs on every target of the scope file at each `retest`, whatever the target's profile and with no line in the record.
    `package-below-fixed` is one.
    A check with `retest = "findings"`, the default, runs only for a closed pair, an open pair that only a person can fix or an open pair with a declined plan.
*   **The operation.** `{"op":"retest"}`, with no field, by an operator or an approver, also while the gateway is stopped.
    The gateway reads its record as `report` does (`record_unreadable` when it cannot, and `record_failed` when another record is at the path, because the refusal line cannot be written either), finds the pairs in `crates/gateway/src/retest.rs`, then loads the scope file (`scope_file_invalid`) and reads `check_deadline_seconds` and the table `[advisories]` (`config_invalid`).
    It then starts a run, as `check` does, and answers at once.
    The run table has one place for a run of `check` and one for a run of `retest`, so a `check` never blocks the timer.
    A second `retest` during a re-test is refused with `run_in_progress` and the `corr` of that run.
    The run goes over every target in scope-file order, with one connection, one `inspect batch` call and one deadline per target.
    It runs the checks of that target's pairs, every `always` check (`retest_checks` in `crates/gateway/src/check_flow.rs`) and the checks they require, each check once.
    The lines are the `run`, gate, `check` and target lines of `check`, with action `retest` and the run's id as `corr`.
    There are no `read` lines, and the check lines have no `profile` and no `reads`.
    The `started` line has `checks`, the check ids of each target, with `skipped` and `skipped_checks`, and no `run` line has `profiles`.
    A target whose release none of the checks with exact releases lists gets the target line, before the line of `boot-os-supported`.
    A target that the scope file does not hold is not run and goes to `skipped`.
    A closed pair whose check id names no built-in check is not run and goes to `skipped_checks` as `{"target","check"}`.
    With no check to run on any target, which with an `always` check in the library means a scope file with no target, the gateway writes one `check` line with state `clean` and `outputs` `{"targets":0}`, action `retest`, with `skipped` and `skipped_checks` added to its `outputs`, and starts no run.
    The answer is `{"ok":true,"corr":<id or null>,"targets":[{"target":<name>,"profile":null}...],"skipped":[...],"skipped_checks":[...],"fingerprint":<fp>}`, and `status` gives the results in pages.
    `seawall status` counts the lines with action `retest` (CUJ 5).
    They are the lines of a part of the checks, so a run of `retest` is never a full check of a target ("7. `crates/cli/`", `status`).
*   **The timer.** `packaging/seawall-retest.timer` (`OnCalendar=daily`, `RandomizedDelaySec=1h`, `Persistent=true`) starts `packaging/seawall-retest.service`, a `Type=oneshot` unit that runs `/usr/local/bin/seawall retest` as the user `seawall-retest`, a member of `seawall-operators`.
    `seawall retest` exits 1 when an entry is not `clean`, so the unit fails and the failure shows in the system journal (CUJ 5).
    A re-test that was stopped or interrupted fails it too.
    An open finding that only a person can fix fails it at every run until a person fixes it.
    A target that fails its gate, also one with no line in the record, fails it too.
    `seawall status` does not count that line, so the journal of the unit names the target.
    A target with no full check that the re-test named shows `no_complete_run` in `seawall status`, whatever the gate gave.

### Test range

Range machines are virtual machines started by a development script.
They are listed in a test scope file, have the helper and both accounts installed, and are checked and fixed through the gateway and executor like any target.
Hardware virtualisation is needed to run the tests, not to run the tool.

The range has twelve machines, three per distribution, Debian 13, Debian 12, Ubuntu 24.04 and Ubuntu 22.04, in three roles: `planted` has one weakness for each check, except the checks that only a variant plants (`VARIANT_ONLY` in `crates/range-test/src/inspect.rs`) or that no machine plants (`NOT_PLANTED`), `clean` has none, and `default` is the cloud image with only the helper, its accounts and the guest agent installed.
[check_library.md](check_library.md), "Range formats", defines the roles, the plant scripts that `range/up.sh` puts on each machine and the arguments of `up.sh`.

The machines run unprivileged under QEMU with user-mode networking, so they need no root on their host.
The copies suite is the exception: it makes a network namespace and starts a systemd unit, so it needs root.
Each machine's SSH forward is bound to `127.0.0.1` of the range host.
Each planted machine also has a loopback address of its own on the range host, `127.0.0.2` to `127.0.0.5` (the key `address` in `range/machines.toml`), with a second SSH forward and a forward of port 8080 on it.
The health check `tcp_connect` connects to port 8080 of the target's `host`, so the fix range test names each planted machine by its address in a scratch copy of the scope file.
Each needs its own address because all of them forward port 8080.
QEMU holds the forwarded socket on the host, so the host completes the TCP handshake whatever the guest's firewall does: the range never sees a real `tcp_connect` failure, and the unit tests of the health checks cover `connect_failed` and `timeout`.
The machines boot official cloud images and are provisioned with cloud-init.
The range host gets the package lists of the dated snapshot once for all machines of a release, and each machine gets the packages that they name from the distribution's normal archive first, so a slow snapshot archive holds up a start less ([check_library.md](check_library.md), "Range formats").
Each machine also has an admin channel: the QEMU guest agent, on a Unix socket of the range host, through which the cases `signed-plans`, `hardware-keys-only`, `default-expected`, `fix-closes` and `state-kinds` of the Rust range test read machine state without SSH, so that no SSH or sudo fix cuts them off.
`hardware-keys-only` also changes the approvers file through it.
`helper-checksum` changes the helper of a clean machine through it and puts the first file back.
The cases `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `way-in`, `way-in-cut`, `way-in-old` and `check-service` run their scripts through it.
`firewall-persist` restarts its machines and runs `systemctl` through it, and `firewall-reads` changes a table through it.
`by-hand` runs the commands of `seawall fix manual` through it, and reads and reboots its machines through it.
`decline` runs those commands through it too.
`validation` asks about its port, reads the SSH log, reboots its planted machines and puts them back through it.
`setup` and `feed-service` send their files and run their scripts through it.
After a failure, `firewall-persist`, `firewall-reads` and `by-hand` also read the state of their machine through it.
After a failed case, the range test also reads the state of the apt jobs of the `default` machines through it.
The other cases read state over SSH, as the tool does.
[range/README.md](../../range/README.md) describes the range host, the scripts and what is planted where.

In CI, range tests run on GitHub-hosted Linux runners, which expose `/dev/kvm` ([GitHub changelog, 2024-04-02](https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/)).
The job user can open `/dev/kvm` only after a udev rule grants access.
The `integration` workflow, `.github/workflows/integration.yml`, adds that rule and runs `scripts/check-integration.sh`, which runs the range tests.
A pull request runs only the parts of the range that its change can affect, and none for a change of the light paths of AGENTS.md.
`xtask range-plan` picks the parts, and a file that no rule names picks every part but the domain range, which has a rule of its own.
It runs on every pull request and in the merge queue, and not on `main`, because the merge queue tests the commit that `main` moves to.
Eight legs with virtual machines run at the same time, four with Debian 13 and Ubuntu 24.04 and four with Debian 12 and Ubuntu 22.04.
Each four divide the cases, and a leg whose cases need only the planted machines starts no other.
So no case of one leg runs after a case of another, and a fault that needs such an order shows only in the workflow `daily`.
Another leg runs the aarch64 tests of the helper, which need no virtual machine.
One more leg runs the domain range, a set of containers that needs no virtual machine ([domain_assessment.md](domain_assessment.md), "Test range for domain assessment"), when a file changed that the domain range can read.
A clean rebase of a pull request whose legs passed does not run them again.
The merge queue runs every case on the merged tree.
It takes the pass of the pull request instead only when every case ran there on exactly the same tree, less than 24 hours ago.
The workflow `ci` follows the same rule: its job `pass` looks for the pass of the pull request, and its job `check` accepts it.
On a pull request, the jobs of `ci` ask for the plan of the range too, and run every step when every part of the range runs.
So a change that needs every part can give the merge queue both passes.
Without a merge queue, a pull request runs every leg.
The last job, `integration`, reports for every pull request and every entry of the merge queue, and fails unless each leg of the plan ran and passed or the workflow has a reason to skip them.
It also fails when a case neither ran nor was left out with a reason.
The workflow `daily` runs every test in full once a day and before a release, with all the range cases of two distributions in one order on the same machines.
It also calls the workflow `copies`, `.github/workflows/copies.yml`, which prepares the tests of a copy of a server.
The copy machine is not built yet, so a systemd unit with no work runs in its place.
The job `kvm` gives this unit `/dev/kvm`, and the job `without-kvm` does not.
Each of the two starts one range machine, `debian-default`, as the target, and it has `/dev/kvm` in both jobs, because `range/up.sh` stops without it.
Each of the two also has the witness, a network namespace with the addresses of a made-up server, its database and its mail server, which records each packet that comes in.
The suite `seawall-range-test --suite copies` first shows that the witness sees packets that are sent on purpose, and that a recording without them fails.
[range/README.md](../../range/README.md), "The witness", describes the network and what a pass does not prove.
These two jobs run on `ubuntu-24.04` and not on the newest runner image, because Ubuntu 24.04 is the first system that the copy machine supports.
They move to `ubuntu-26.04` once the copy machine supports that release.
Two more jobs, `shelf (newest)` and `shelf (older)`, start the `default` machines and run the case `copy-shelf` of the range test, which gets their packages from the public archives.
A run of every case leaves it out, because a slow archive must not stop a change of another part.
No check of a pull request needs the workflow `copies`, but a failed job makes the full run fail, which holds back a release and every heavy merge.
The workflow `drift`, `.github/workflows/drift.yml`, starts the `default` machines from the newest daily cloud images once a week, compares every check with its expected state, and opens an issue on a failure ([check_library.md](check_library.md), "Keeping checks true to the distribution").
It is not a gate.
CI never reaches the owner's first node.
The SSH range on the first node is for local and builder runs only.

## Alternatives Considered

#### Nothing installed on targets, with permission rules listing commands

*   **Pros**: Nothing to install or audit on a target.
*   **Cons**: A permission rule can name a command.
    It cannot safely limit what the command's parameters do.
    The write account then equals full control.
*   **Reason for Rejection**: Review found that the containment claim does not hold without a check on the target.
    Replaced by the helper.

#### A long-running agent on each target

*   **Pros**: It acts when the tool is unreachable, and reports events at once.
*   **Cons**: Always running and listening, so it is itself exposed, and it must be patched on every target.
*   **Reason for Rejection**: The helper runs only when called over SSH and has no network interface.

#### Signed plans between gateway and executor

*   **Pros**: Another local process cannot forge a plan.
*   **Cons**: Both services run on one machine.
    The socket already admits only the gateway's user.
    A signature adds key handling without closing a path.
*   **Reason for Rejection**: Removed in review.
    A signature between two services on one machine stays rejected, because the helper is the check that matters.
    What is adopted is the approver's signature over the plan block, which the helper checks on the target ([check_library.md](check_library.md), "Approver-signed plans").

#### Checks from outside the network with a probe

*   **Pros**: Tests what the internet can reach, which is what an attacker sees.
*   **Cons**: Needs a second machine and a file exchange.
    Results cannot be re-run by the timer.
*   **Reason for Rejection**: Deferred.
    Seawall judges exposure from inside.

#### Copies of real servers for testing a fix first

*   **Pros**: A fix is tried before it touches the target.
*   **Cons**: A copy differs from its target.
    Building one needs base images and a package source.
*   **Reason for Rejection**: Deferred at first, because Seawall applies only fixes whose reverse restores a saved state.
    [copies.md](copies.md) now designs such copies, and they are not built yet.

#### A benchmark with an AI attack agent

*   **Pros**: A public result that speaks to the product's purpose.
*   **Cons**: Brings an attack agent, a model credential and outbound access into a tool that otherwise needs none.
*   **Reason for Rejection**: Deferred.

#### A database index over the record

*   **Pros**: Fast queries.
*   **Cons**: Nothing in the tool needs them.
*   **Reason for Rejection**: Deferred until an interface needs it.
    The library `crates/web` for the page does not need one: it folds the record in memory and keeps nothing on disk ("11. `crates/web/`").

#### All eight product behaviors designed in one document

*   **Pros**: Matches the author's intent to build the whole product.
*   **Cons**: Two review rounds found that breadth left each mechanism undesigned.
*   **Reason for Rejection**: Each part of the product gets its own design document in `docs/designs/`.

#### The gateway settles an unknown plan again by itself

*   **Pros**: Nobody has to run a command once the target is back.
*   **Cons**: Every cause of an `unknown` end but the wait for the expiry needs a repair by a person, and the person knows when it is done.
    A repeat needs a scheduler, sends traffic to a broken target and writes record lines that nobody asked for.
*   **Reason for Rejection**: A person runs `seawall fix settle <target>` after the repair.

#### Both a repeat and a command for an unknown plan

*   **Pros**: The command helps at once, and the repeat helps a person who forgot it.
*   **Cons**: Two ways to the same end, with the costs of the repeat and a rule for when the two meet.
*   **Reason for Rejection**: The command alone settles every case that the repeat settles.

#### Product directions set aside earlier

Hidden instructions in decoy pages to identify AI agents ([NebuSec](https://nebusec.ai/research/artexpot/), see Q3).
A feed of attacker fingerprints ([andpalmier](https://andpalmier.com/posts/agentic-frameworks-beyond-artex/), see Q3).
Integrity monitoring for coding-agent configuration.
General code scanning.
The reasons are in the author's landscape research and the investigation notes, which are kept outside this repository.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Privacy.** The tool sends nothing off its machine except SSH to the targets.
    The program `seawall-fetch` sends HTTPS requests for the public security feeds, once a day from a timer or when an operator starts it ([check_library_advisories.md](check_library_advisories.md), "Fetch and conversion").
    The lookup service `seawall-lookupd` sends DNS queries to the internet when the gateway asks it, for `domain_prove`, `discover` and `domain_daily`.
    For `discover`, it also sends HTTPS requests with the domain name to crt.sh, and with the addresses of its hosts to the address registries ([domain_assessment.md](domain_assessment.md), "The lookup service" and "Outbound traffic").
    Cert Spotter gets the domain name too, but only when the operator turned it on with `--certspotter`.
*   **Rollback.** Every applied step has a saved state on the target and a reverse.
*   **Uninstall.** `seawall uninstall` reverses nothing on a target: a step that stays applied stays, except that a firewall step lasts only until the next reboot, because the commands remove the firewall boot unit and its table file.
    It lists every `placed` event without a matching `removed` event, warns about each plan that the record leaves open and prints the commands for each target.
    The commands first close the sockets, wait for the fixes that run and list the waiting plans and the guard timers, so that the operator can reverse each plan that must not stay.
    A comment before the stop of the timers warns that a plan with a timer still waits for its `confirm`.
    That warning also covers a plan that the record does not show, such as one of a record that cannot be read.
    Then they stop the guard timers and wait for a reverse that a timer started.
    Only then they close the sockets of the two guards, because an undo of an SSH fix or a firewall fix needs its guard.
    Last, they remove the helper, the sockets and their services, the firewall boot unit with the drop-ins of `nftables.service`, the accounts, the login folders with their key files, the table files, the saved states and the names of the waiting plans.
    They also remove the `sudo` rule and the home folders of the accounts that an earlier version left.
    On the tool's machine it disables the units and removes the tool's own files: the unit files, `/etc/seawall/`, the keys, the sysusers file, the service users and groups and the programs.
    It keeps the record, given to root, so that it stays checkable without the tool (CUJ 6).
    It keeps the content folder in the same way, because the record names its files.
    A second run removes nothing.
*   **Upgrade.** The record's schema version is checked at start.
    An upgrade never rewrites past lines.
    A new helper version is installed by the operator, and the tool refuses a target whose helper checksum it does not expect.

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A flaw in the helper | Commands run as root on a target | The parsers of most facts run with no right of root. Rust with no unsafe code of its own, closed parameter rules, tests for refused input, outside review before first release | Not removed. |
| The tool's machine is compromised | Signed changes reversed or held back, facts misreported | The helper limits what can be done, and applies only a plan whose block an enrolled approver key signed | Denial of service on targets. Signed plans, when an approver signs on the machine. |
| An approver key is stolen | Plans signed for every target where the key is enrolled | Enrollment by a person with root on each target, revocation on the tool's machine and removal on the targets, the plan's expiry | When an attacker also holds the executor, plans that the key signed reach a target until its line is removed there. |
| A fix cuts SSH access | The tool cannot reverse it | Lock-out guard on the target | A fault in the target's timer service. Named on the fix card. |
| A fix breaks something the health check does not test | Outage | Approval required. Fix card states what is not tested | Depends on the approver. |
| The operator never stores a fingerprint off the machine | Record edits go undetected | Printed after every command | Not removed. |
| The author's range flatters the tool | Range tests prove less than they appear to | Stated as a limit of G5 | Not removed. |
| One maintainer | Slow fixes to the tool | Small scope | Not removed. |

--------------------------------------------------------------------------------

### Additional Resources

The other designs in `docs/designs/`: [check_library.md](check_library.md), [domain_assessment.md](domain_assessment.md), [models_local_operation.md](models_local_operation.md) and [copies.md](copies.md).

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are relative to the repository root.
The program is named `seawall`.

### Dependencies

The versions were checked on 2026-12-18.
[docs/dependencies.md](../dependencies.md) lists each library with its features, its users, its license and the newest release on that day.

| Need | Library | Checked that it exists | Version |
| --- | --- | --- | --- |
| SSH client | `russh` | Yes | 0.66.2 with `default-features = false` and the features `ring`, `cipher-aes-gcm` and `kex-ecdh`. It keeps curve25519 key exchange as the first choice. `kex-ecdh` adds the ECDH key exchanges on the NIST curves P-256, P-384 and P-521, because a server that passes the check `ssh-kex-fips` offers no curve25519. russh leaves them out of its default list, so the clients set their own list (`preferred` in `crates/gateway/src/ssh.rs`). Every client also turns on TCP_NODELAY (`session_config` in the same file), which russh leaves off: a call sends several small messages, and without the option the system holds each one until the target confirms the one before. The feature `kex-dh` stays off: its arithmetic is not constant-time, and its 8192-bit group takes half a second for each connection. So a server that offers only finite-field Diffie-Hellman groups is `unreachable`. The client also keeps chacha20-poly1305, AES-GCM and `ssh-ed25519` keys, with no C build of `aws-lc-rs` |
| Async runtime | `tokio` | Yes, required by `russh` | 1.55.1, checked on 2026-12-28, with the features `rt`, `net` and `time`, and in the gateway also `sync`, `macros` and `io-util` for the client of the lookup service and the SSH client |
| Fingerprint, helper checksum | `sha2` | Yes | 0.11.3 |
| JSON | `serde`, `serde_json` | Yes | `serde_json` 1.0.157 with its `float_roundtrip` feature, and `serde` 1.0.230 with its `derive` feature for the scope file and the area files. The `float_roundtrip` feature makes a float print the same after a parse, which the chain check needs |
| TOML | `toml` | Yes | 1.2.3 with `default-features = false` and the features `std`, `parse` and `serde` |
| Command line | `clap` | Yes | 4.6.10 with its feature `derive` |
| SSH keys of `init`, the approver's key, plan signatures | `ssh-key` | Yes, already used through `russh` | 0.7.0 with `default-features = false` and the features `std` and `ed25519`, and in the command line `encryption` for the passphrase of the approver's key |
| Plan signature check | `ed25519-dalek` | Yes | 3.0.0 with `default-features = false`, in `protocol`, and in the tests of the helper and the gateway |
| Generated input for the tests of the readers of server text | `proptest` | Yes | 1.12.0 with `default-features = false` and the feature `std`, only in tests. It makes a failing input smaller, and it runs on the pinned compiler, while `cargo-fuzz` needs a nightly one |
| Passphrase prompt without echo | `rpassword` | Yes | 7.5.5, in the command line |
| Random keys, the installation identifier, and the port, the code and the key of the page | `rand` | Yes | 0.10.5. `rand::rng()` is a cryptographic generator seeded from the operating system |
| Caller's user and groups, record lock, record files in the open folder, stop signals of the gateway, owners and modes of `init`, the clock and the user check of the page, the processor time of a reader in the tests | `nix` | Yes | 0.32.0 with the feature `fs` in `evidence`, `fs`, `net`, `signal`, `socket`, `uio` and `user` in the gateway, `socket` and `user` in the executor, `fs` and `user` in the command line, `socket`, `time` and `user` in `web`, and `time` in `generated-input`, only in tests |
| Patterns of the reviewed list of the lock lab | `regex` | Yes | 1.13.2 with `default-features = false` and the features `std` and `unicode-perl`, in `lock-lab` only, which never ships. Without `unicode-perl`, it refuses the `\d` of the list |
| System calls of the lock lab | `libc` | Yes, already used through other libraries | 0.2.192, on Linux only, in `lock-lab` only. `nix` has neither `capset` nor `kcmp`. The unsafe code around the calls is in one file, `crates/lock-lab/src/inventory/sys.rs` |
| Head of an HTTP request to the page | `httparse` | Yes, already used through `ureq` | 1.10.1, checked on 2026-12-24. The server around it is own code in `crates/web`, because a framework brings more code than one page needs |

The page of `web/` uses npm packages, which its lock file pins: `solid-js`, `@solidjs/web` and `@solidjs/signals` 2.0.6 in the browser, `@solidjs/compiler` 2.0.5, `esbuild` 0.28.2 and `typescript` 7.1.2 for the build only, and `playwright-core` 1.66.1 for the tests only.
`playwright-core` starts the Google Chrome of the machine and downloads no browser.
The versions were checked on 2026-12-24, and [docs/dependencies.md](../dependencies.md) lists them with the fonts and Node.js.
No Rust program needs them to build.

The `ring`, `russh` and `curve25519-dalek` crates pull older versions that the workspace cannot remove: `getrandom` 0.2.17 (from `ring`), `nix` 0.31.4 (from `russh-cryptovec`) and `syn` 2.0.119 (from the proc macros of `curve25519-dalek`, `delegate` and `enum_dispatch`).
`deny.toml` skips these three in its duplicate check, and checks only the Linux and macOS targets, since the tool runs on Linux.

Crate order, each depending only on those before it: `evidence`.
`protocol`.
`advisories` (uses `protocol`).
`checks` (uses `advisories` and `protocol`).
`copy-rules` (uses `protocol`).
`model` (uses `checks` and `copy-rules`).
`modeld` (uses `model`).
`domain` (uses `protocol`).
`range-stubs` (uses `domain`).
`https` (uses `domain`).
`data-tool` (uses `checks`, `domain`, `https` and `protocol`).
`lookup` (uses `domain` and `https`).
`gateway` (uses `advisories`, `checks`, `domain`, `evidence` and `protocol`).
`executor` (uses `gateway` and `protocol`).
`web` (uses `checks`, `evidence`, `gateway` and `protocol`).
`cli` (uses `checks`, `domain`, `evidence`, `gateway`, `model`, `protocol` and `web`).
`helper` (uses `protocol`).
`setup` (uses `protocol`).
`range-test` (uses `checks`, `domain`, `protocol` and `setup`).
`library-tool` (uses `advisories`, `checks` and `protocol`).
`fetch` (uses `advisories` and `protocol`).
`record-trace` and `xtask` (use none).
`generated-input` (uses none), which the tests of `protocol`, `advisories`, `checks`, `copy-rules`, `domain` and `lock-lab` use.
`lock-lab` (uses none).

### Target Files to Create/Modify

#### 1. Repository root

*   `Cargo.toml` (Create): workspace.
*   `Cargo.lock` (Create): produced by the first build and committed.
*   `rust-toolchain.toml` (Create): pins the compiler.
*   `LICENSE` (Create): Apache-2.0.
*   `README.md` (Create): what the tool claims and does not claim.
    A link to the install steps in `docs/install.md`.
*   `SECURITY.md` (Create): how to report a flaw.
*   `CONTRIBUTING.md` (Create): contribution terms.
*   `deny.toml` (Create): allowed licenses.
*   `.github/workflows/ci.yml` (Create): runs `scripts/check.sh` (build, unit tests and lint) on pull requests, in the merge queue and on pushes to `main`, on a GitHub-hosted runner, with sccache on the GitHub Actions cache.
    On a pull request and in the merge queue, five jobs run one part of the steps each, and the job `check` fails when a step or a Rust test ran in no part or a test ran in two (`scripts/check-parts.sh`).
    A pull request runs only the steps and the Rust tests that the change can affect.
    When the change needs every part of the test range, the pull request runs everything, so that the merge queue can take its pass for both workflows.
    The merge queue runs everything that did not already pass on the same tree, and a push to `main` only compiles, to fill the cache.
    Its jobs `helper-build` and `helper-sums` build the helper on Linux and fail when that build is wrong or missing (`scripts/helper-sums.sh`).
    Its jobs `helper-build-macos` and `helper-compare` build it on macOS and fail when the checksums differ.
    A missing macOS build is shown as not compared, and a merge does not wait for it.
    The daily run leaves these two jobs out.
    On a pull request, it also shows the lines of tests and of the product, as information only.
    It gets zig from the first of several sources that delivers it, and checks each source against the same pinned checksum (`scripts/fetch-pinned.sh`).
    Range tests run where "Test range" says.
*   `CLAUDE.md` (Create): points to `AGENTS.md` and `llms.txt`, for tools that read `CLAUDE.md` and not `AGENTS.md`.
    It holds no rule of its own.
*   `llms.txt` (Create): an index of the documents in the llms.txt convention, one link and one line each.
*   `crates/README.md` and `scripts/README.md` (Create): what the folder holds, its entry points, its test command and the design sections or rules it serves.
*   `.github/workflows/integration.yml` and `scripts/check-integration.sh` (Create): the `integration` workflow and its script.
    They run the range tests on a GitHub-hosted Linux runner, as "Test range" says, and the domain range of [domain_assessment.md](domain_assessment.md).
    They are gate files of AGENTS.md.
*   `.github/workflows/daily.yml` (Create): runs `ci.yml`, `integration.yml` and `copies.yml` once a day on `main`, with the tests that a pull request leaves out.
    `release.yml` calls it, and publishes nothing when it does not pass.
*   `.github/workflows/copies.yml` (Create): the jobs `kvm`, `without-kvm`, `shelf (newest)` and `shelf (older)` of "Test range", with read-only rights and no secrets.
    `daily.yml` calls it, and a person can start it by hand.
*   `specs/` (Create): TLA+ models of the fix flow, the approver-signed plans and the order of the record lines, with their TLC `.cfg` files, a seeded config for each invariant, `suite.json` and a README.
    `scripts/check.sh` checks them with everystate ([docs/dependencies.md](../dependencies.md)), a build-time tool that never ships.
*   `web/` (Create): the source of the page, its lock file, its fonts, its build script `build.mjs` and its tests.
    `cargo run --locked -p xtask -- web-build` builds it into `web/dist/`, which Git ignores.
    [web/README.md](../../web/README.md) describes the output, the forbidden words and the size limits.
    `src/session.ts` is the page's half of the contract with the server.
    It exchanges the code in the address for a key, and asks for the user, the role and the list of servers.
    `src/state.ts` keeps the last answer and waits for news.
    `src/detail.ts` keeps the answer about the one server, problem or fix on the screen.
    It drops an answer that comes too late, and shows no state while the list has a trouble.
    After an answer with a trouble, it asks again by itself, because the list can stay the same when the record is whole again.
    It also asks again after a minute, because a check gets old by the clock alone and the list can stay the same then too.
    `src/list.ts` keeps the selected row, the search, the filter and the place in the list in memory, so the way back ends on the same row.
    While the list has a trouble, the filter does not apply, because the rows that stay show their state.
    `src/keys.ts` holds the one table of keys, and no key changes a server.
    `src/fixes.tsx` is the list of fixes and the screen of one fix, with the addresses `#/fixes` and `#/fix/<plan id>`.
    `src/panel.tsx` has its two panels, which say what an approver does in the terminal, and neither shows a command that approves.
    `src/fixstage.ts` turns the state of a fix into shapes, as a pure function.
    `src/server.tsx` and `src/problem.tsx` are the screens of one server and of one problem, with the addresses `#/server/<name>` and `#/problem/<name>/<check>`.
    `src/lane.ts` turns the past of a server into shapes, as a pure function.
    `src/record.ts` keeps the answer about the lines of the record, and drops the lines after two questions without an answer.
    `src/lines.tsx` is the screen of the record, with the address `#/record` for the newest lines and `#/record/<seq>` for the lines before that one.
    The page shows the commands for an export and an anchor as text to copy, and runs none.
    The page computes no state, except that a waiting plan expires by the clock, so every other rule about a state is in Rust only.
    `test/serve.mjs` serves a build with saved answers and the content policy of the real server, for the tests and for a person.
*   `crates/record-trace/` (Create): `seawall-record-trace`, a build-time program that converts the record of a run, and the helper calls of the `signed-plans` range case, into traces for `everystate conform`.
    It does not ship.
*   `crates/lock-lab/` (Create): `seawall-lock-lab`, the lab for the locks of services.
    A lock is a set of systemd settings, in a file beside the unit, that takes away what a service never needs.
    The program lists from inside a locked service what it can write, start, connect to and signal, and compares that with a reviewed list.
    It also runs a service free and with a lock in a container, and compares the two.
    It runs on a test machine only and does not ship.
    [crates/lock-lab/README.md](../../crates/lock-lab/README.md) describes the commands and the limits.
*   `crates/setup/` (Create): `seawall-setup`, the setup program for the reads of a target ("What the tool places on a target").
*   `.github/workflows/release.yml` (Create): on a pushed version tag `vX.Y.Z`, rebuilds both helpers on Linux and on macOS, checks both builds against `helper/SHA256SUMS.release` and publishes a GitHub release with the helpers of Linux.
    Without a macOS build that passed, it publishes nothing, and its job `not-published` says why.
    Its job `publish`, which runs no build, has `contents: write`, and its build jobs have `contents: read`.
    `CONTRIBUTING.md` says how a release is made.
*   `.github/workflows/advisory-feeds.yml` and `scripts/advisory-feeds.sh` (Create): once a week and by hand, run `seawall-fetch` on the live security feeds.
    Its job `feeds`, which builds and runs the program, has `contents: read` only.
    After a failure, its job `issue`, which runs no build, opens or updates one GitHub issue, and has `contents: read` and `issues: write`.
    [check_library_advisories.md](check_library_advisories.md), "Testing", describes it.
*   `.github/workflows/drift.yml` and `scripts/drift.sh` (Create): once a week and by hand, compare the newest daily cloud images with the expected states of the checks.
    Its job `drift`, which boots the images, has `contents: read` only.
    After a failure, its job `issue` opens or updates one GitHub issue, and has `contents: read` and `issues: write`.
    [check_library.md](check_library.md), "Keeping checks true to the distribution", describes it.
*   `scripts/lib/issue.sh` (Create): the function that opens or updates the issue of a scheduled job, for `scripts/advisory-feeds.sh` and `scripts/drift.sh`.

#### 2. `helper/`

*   `helper/SHA256SUMS.release` and `helper/SHA256SUMS.previous` (Create): the SHA-256 lines of the helper binaries of the newest release and of the one before ([check_library.md](check_library.md), "The Rust helper").
    `crates/xtask` generates `helper/SHA256SUMS` for the binaries of the tree, and Git ignores it.
*   `helper/seawall-check.socket`, `helper/seawall-files.socket`, `helper/seawall-read-ssh.socket`, `helper/seawall-read-firewall.socket`, `helper/seawall-check-root.socket`, `helper/seawall-fix-ssh.socket`, `helper/seawall-fix-account.socket`, `helper/seawall-fix-firewall.socket`, `helper/seawall-guard-ssh.socket` and `helper/seawall-guard-firewall.socket` (Create): the sockets of the way in, each with its template service, such as `helper/seawall-check@.service`.
*   `helper/seawall-undo-ssh@.service` and `helper/seawall-undo-firewall@.service` (Create): the services that the undo timers of an SSH fix and a firewall fix start.
*   `helper/seawall-firewall.service` (Create): the firewall boot unit, which runs `seawall-helper load-tables` before the network services and waits for no mount.
*   `helper/nftables-seawall.conf` (Create): the drop-in `seawall.conf` of `nftables.service`, which runs `load-tables` after each start, reload and stop, and restarts the boot unit when that fails.
*   `helper/nftables-seawall-ruleset.conf` (Create): the drop-in `00-seawall.conf` of `nftables.service`, which runs `load-ruleset` in place of the stock commands, with these as the fallback.
*   `helper/install.md` (Create): steps for the operator: create the accounts, install the helper, the firewall boot unit with the drop-ins of `nftables.service`, and the sockets of the way in, install the tool's two public keys.
*   `helper/README.md` (Create): the files of the folder, its test command and its design sections.
*   `helper/tests/refused_input.sh` (Create): cases the helper must refuse: unknown mode, unknown step type, port out of range, malformed address, account not in an allowed list, the seawall accounts, root, extra arguments, shell metacharacters in any parameter.
    It prints the list (`--list`), and the tests of `crates/helper` run the cases.
    Removed since: the list lives in `crates/helper/tests/common/`, which the tests of `crates/helper` and the case `refused-forced` of `seawall-range-test` read.

#### 3. `crates/evidence/`

*   `crates/evidence/Cargo.toml` (Create): crate definition.
*   `crates/evidence/README.md` (Create): the files of the crate, its test command and its design sections.
*   `crates/evidence/src/lib.rs` (Create): `read_all`, `verify_chain` and `read_chain`, which checks the chain and passes each parsed line to a function in one pass, so the fingerprint covers exactly the lines read.
    `Snapshot` fixes the end of the record, so a read can go on while the writer appends.
    The design's `append` is `Writer::append` in `writer.rs`.
*   `crates/evidence/src/event.rs` (Create): kinds, states and key order.
*   `crates/evidence/src/writer.rs` (Create): `Writer::open` and `Writer::append`: serialise, append, flush, rotate by size.
    `open_folder` opens the folder and creates it when it is missing, and `Writer::open_in` opens the writer on that handle, for a caller that locks the folder first.
    `Writer::check` compares the open folder and file with the path and refuses a next record file that another program made, and `Writer::check_for_read` does it for a read ("Record", "One record").
*   `crates/evidence/src/audit.rs` (Create): the check of a folder made for an auditor: the chain, the anchor, the file list and the stored content.
    [models_local_operation.md](models_local_operation.md), "Audit export", describes the folder.
*   `crates/evidence/src/follow.rs` (Create): `Follower`, which checks files side by side, follows the record, reads a part of it again and reads a broken record up to its first break ("Record", "Following the record").
*   `crates/evidence/tests/follow_tests.rs` (Create): files side by side against `verify_chain` on the samples and on broken copies, and parts that are read again.
*   `crates/evidence/tests/audit_tests.rs` (Create): writes the sample audit folder, and checks it and changed copies of it.
*   `crates/evidence/tests/chain_tests.rs` (Create): cases: edited line, removed line, swapped lines, continuation across two files, another folder or file in the place of the record, and a next record file that another program made.
    It also writes each fixed sample with the crate, compares it byte for byte, and verifies it with `verify_chain`.
    With `scripts/tests/test_verify_chain.sh`, which runs `scripts/verify_chain.py` on the same samples, it shows that the crate and the verifier agree byte for byte.
*   `crates/evidence/tests/sample/` (Create): the fixed samples, each a record and its last fingerprint in the anchor file format.
    `v1/` holds seven version 1 lines in two files.
    `mixed/` continues it with version 2 lines, `v3/` continues `mixed/` with version 3 lines, `v4/` continues `v3/` with version 4 lines, and `v5/` continues `v4/` with version 5 lines.
    `audit/` holds a small audit folder and its last fingerprint.
*   `scripts/verify_chain.py` (Create): standalone verification, standard library only.
*   `docs/evidence-schema.md` (Create): the format.
*   `scripts/tests/test_verify_chain.sh` (Create): CUJ 6 as a scripted test.
    It runs `scripts/verify_chain.py` on the samples, on edited copies of them and on the record of the sample audit folder.

#### 4. `crates/checks/` and `checks-library/`

*   `crates/checks/Cargo.toml` (Create): crate definition.
*   `crates/checks/src/lib.rs` (Create): the class of a check and the re-exports of the library types and of the closed lists of `crates/protocol`.
*   `crates/checks/src/library.rs` (Create): the library API of [check_library.md](check_library.md) "Check format": `Library::built_in`, `Library::parse_area`, `Library::profile`, `Library::resolve`, `Library::check`, `Check::needed_reads`, `Check::evaluate`, `Check::plan` and `counts_as_accepted`.
*   `crates/checks/src/format.rs` (Create): the area-file format, its refusals and `FormatError`.
*   `crates/checks/src/compare.rs` (Create): the comparisons of "Check format" and the value forms that each fits.
*   `crates/checks/src/evaluators.rs` (Create): the closed list of the key `evaluator`, with the reads and the item keys of each name.
*   `crates/checks/src/advisory_checks.rs` (Create): the three evaluators of [check_library_advisories.md](check_library_advisories.md), which compare the installed packages with the security data and the installed kernels with the running one.
*   `crates/checks/src/areas.txt` (Create): the names of the areas, one per line.
*   `crates/checks/build.rs` (Create): embeds `checks-library/<area>.toml` for each area of `src/areas.txt` whose file exists.
*   `crates/checks/tests/format_tests.rs` (Create): each refused form of the area format, an area file with `[defaults]` and an override, the closed lists against "Closed lists", and the "Status" cells of the tables of [check_library.md](check_library.md).
*   `crates/checks/tests/advisory_checks_tests.rs` (Create): the evaluators on package lists, with advisory data in each state, incomplete reads, packages without an answer and the limits.
*   `crates/checks/README.md` (Create): the files of the crate, its test command and its design sections.
*   `checks-library/ssh.toml` (Create): the check `ssh-password-login`.
*   `checks-library/accounts.toml` (Create): the check `default-account-unlocked`.
*   `checks-library/firewall.toml` (Create): the check `management-port-public`.
*   `checks-library/boot.toml` (Create): the check `boot-os-supported`.
*   `checks-library/packages.toml` (Create): the check `package-below-fixed`, with the one package the range plants.
*   `checks-library/README.md` (Create): the area file format, the area files and their checks, what the range plants, and its test command.
*   `crates/checks/tests/library_tests.rs` and `crates/checks/tests/facts_*.rs` (Create): load the built-in library and hold each check to its row of "Check files" and to what `range/README.md` and `range/machines.toml` plant.
    It tests the comparisons, `Check::evaluate`, `Check::plan`, the profiles and `counts_as_accepted`, and that each `.toml` file of `checks-library/` is an area of `src/areas.txt`.

#### 5. `crates/gateway/`

*   `crates/gateway/Cargo.toml` (Create): crate definition, with the binary `seawall-gatewayd` and a library target.
*   `crates/gateway/build.rs` (Create): refuses missing helper checksums, and in a release build checksums of other helper sources.
*   `crates/gateway/src/lib.rs` (Create): the library target with the public modules `scope` and `read`, which the gateway's binary and the executor share, so both check a target the same way, `ssh`, the SSH client that `read` uses, `approvers`, `config` and `lookup_client`, which only the gateway and its tests use, and `report`, `run_line` and `role`, which the gateway and `crates/web` share.
*   `crates/gateway/README.md` (Create): the arguments of `seawall-gatewayd`, the files of the crate, its test command and its design sections.
*   `crates/gateway/src/main.rs` (Create): the service, its socket, caller identity, the record writer, the refusals, the thread that writes the counts of `no_role.rs`, the accept loop, the role lookup of the group members at the start, the connections on a stop place, and the stop by SIGTERM or SIGINT.
    Its unit tests cover two users without a role that send 500 requests each, the shared count, an operator who is served meanwhile, a line that is too long, a count line that cannot be written, and the thread.
    Behind the real accept loop, they also cover 16 users without a role that hold every place they can get while an operator checks and plans, an approver approves and a `stop` gets through, the stop places with their 5 seconds, one role with all its places taken, a flood of connects, the backlog on Linux, the closed connections in the counts, lookups that hang or fail, and the lookup of the members at the start.
    The accept loop takes the function that reads the user id and the one that looks up the role as arguments, so the tests give it users of their own.
*   `crates/gateway/src/places.rs` (Create): the places of the connections and the last role of each user ("Messages"), with no socket and no thread.
*   `crates/gateway/src/log.rs` (Create): the thread that prints every message of the gateway, with its queue, and the panic hook that sends the text of a panic to it ("Messages").
    A lint in `crates/gateway/Cargo.toml` refuses `eprintln!` in the crate.
*   `crates/gateway/src/no_role.rs` (Create): the windows and the counts of the refused requests without a role and of the closed connections ("Messages"), with no record and no thread, so its unit tests give the time.
*   `crates/gateway/src/scope.rs` (Create): the scope file and its checks, the profile of each target, the domains, the lookup by name, the host-key pin and its SHA-256 fingerprint, and the expected helper checksums: `expected_helper_checksums()` gives the lines of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`, built into the gateway.
*   `crates/gateway/src/ssh.rs` (Create): the one SSH client: it pins the host key, signs in as the user that the caller names, runs a command, and can hand over its output line by line ([domain_assessment.md](domain_assessment.md), "Reuse").
    Its tests are in `crates/gateway/tests/ssh_tests.rs`.
*   `crates/gateway/src/read.rs` (Create): runs `seawall-helper inspect` over SSH as `seawall-read` for any fact of the closed list.
    It checks the fact and its argument with the forms of the helper before it connects through `ssh.rs`, applies the timeouts and maps the exit status to a reason.
    It has separate public functions to connect (pin, SSH user, key, inactivity timeout), to read the gate's `helper_checksum` on a connected session and to run one command on it with a timeout, which the executor uses as `seawall-write`.
    It also reads a list of facts on one target with one connection and one `inspect batch` call (`inspect_batch`), with the output limits, the channel timeouts, a deadline from the caller and the fallback to one `inspect` per fact for a helper from before `inspect batch`, within the same channel timeout and deadline.
    The entries that arrived before a channel closed with no exit status keep their values.
    A run of `check` or `retest` reads each target with one batch.
    The gate of `scope_check` and the fix flow read each fact with its own call.
    The text of a failed read is cut at 4 KiB.
*   `crates/gateway/src/check_flow.rs` (Create): the reads of a batch, the evaluation of the checks of a profile or of a re-test from the batch's results, the per-read flow of `fix_plan`, the checks that `retest` runs on a target (the checks of its pairs and every `always` check), and the run id.
*   `crates/gateway/src/config.rs` (Create): the configuration file: its size limit, its keys, their ranges and their defaults, read at start and at each `check`, `retest`, `fix_plan`, `advisories_import` and `advisories_status`.
*   `crates/gateway/src/advisories.rs` (Create): the import of the security data, the gateway's own copy of it, and the answers to `advisories_import` and `advisories_status` ([check_library_advisories.md](check_library_advisories.md), "Import").
*   `crates/gateway/src/fix_flow.rs` (Create): plan, approval, intent, call to the executor, health check, outcome, reverse.
    It holds the plan table with its reservation, expiry and busy targets, the plan id, the executor client, the state map, the claim and the waits of `fix_settle`, and the run of `fix_approve`, `fix_decline` and `fix_reverse` against a trait for the executor, a trait for the health checks, a settlement of a failed apply and a record write, so its unit tests fake each one.
    Every request to the executor, the `cancel` of the recovery included, goes through one function with one deadline for the connect, the write and the read.
    A plan holds the state of the target from before its step, for the health checks that compare it.
*   `crates/gateway/src/declines.rs` (Create): the memory of declined findings, folded from the record lines, with `declined_before` and the marks of check lines ("Record", "Declines").
*   `crates/gateway/src/retest.rs` (Create): the pairs of target and check id of the record that `retest` runs ("Re-test"), as a pure scan of the record lines, and the closed pairs whose check id names no built-in check.
*   `crates/gateway/src/report.rs` (Create): the current state of each target for `report`, from its latest complete run with the profile of the scope file, as a pure scan of the record lines, with the counts by area and exposure, the ranked findings and the exit code.
    `crates/web` uses the same rule, so a page and `seawall report` give the same states.
    `Step` is the small part of a line that the rule needs, so a reader can make the steps of several files side by side.
*   `crates/gateway/src/run_line.rs` (Create): one record line of a run as `status`, `report` and `crates/web` read it.
    Of the values that were read on the target, it keeps only the keys of the items and the left-out folders of a scan.
*   `crates/gateway/src/domain_flow.rs`, `crates/gateway/src/runs.rs` and `crates/gateway/src/passive.rs` (Create): the ownership proof of a domain, the runs of domains, and the mail and DNS checks of a passive run, with their tests in `crates/gateway/tests/domain_tests.rs` and `crates/gateway/tests/lapse_tests.rs` ([domain_assessment.md](domain_assessment.md), "Runs").
*   `crates/gateway/src/recover.rs` (Create): unfinished actions at start, the settlement of one plan after a failed apply, and that of the claimed plans of a `fix_settle`.
    The scan of the record into the open runs of domains, the unsettled plans, the plans to keep and the stop state, and the map from a read of `pending` to an outcome state, against a trait for the read, so its unit tests fake it.
*   `crates/gateway/src/startup.rs`, `crates/gateway/src/drafts.rs` and `crates/gateway/src/content.rs` (Create): the one read of the record at start, the state and the rules of the draft check files, and the content folder ([models_local_operation.md](models_local_operation.md), "Drafts, the content store and approval").
*   `crates/gateway/src/approvers.rs` (Create): reads `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` at each `fix_approve` and checks the signature, the key's user and its revocation before any target call ([check_library.md](check_library.md), "Approver-signed plans", "The gateway").
*   `crates/gateway/src/lookup_client.rs` (Create): the client of the lookup service, with its tests in `crates/gateway/tests/lookup_client_tests.rs` ([domain_assessment.md](domain_assessment.md), "The lookup service").
*   `crates/gateway/tests/scope_domain_tests.rs` and `crates/gateway/tests/test_hooks_off.rs` (Create): the rules of the `[[domain]]` tables, and a build without the feature `test-ranges` that has no test hook ([domain_assessment.md](domain_assessment.md), "Test hooks").
*   `crates/gateway/tests/support/signing.rs` (Create): signs plan blocks for the tests of the gateway and of `main.rs`.
*   `crates/gateway/tests/support/feed.rs` (Create): writes generations of made-up security data for the tests of the import.
*   `crates/gateway/tests/support/full_pipe.rs` (Create): a full pipe whose reader does not read, for the tests of the gateway and of `main.rs`.
*   `crates/gateway/tests/support/fix_approve_unknown.json` (Create): the response of a `fix_approve` that ended `unknown`, which a unit test of the gateway builds and a test of the command line reads.
*   `crates/gateway/tests/support/fix_settle.json` (Create): the same for the response of a `fix_settle` that left a plan `unknown`.
*   `crates/gateway/tests/support/clock.rs` (Create): moves tokio's clock past a time limit while a call runs, and waits in real time, with a limit, for what the test server must see first.
    The tests of `crates/domain` and `crates/range-test` use it too.
*   `crates/gateway/tests/support/closed_port.rs` (Create): a held port that refuses each connection.
    The tests of `crates/fetch` and `crates/modeld` use it too.
*   `crates/gateway/src/clock.rs` (Create): the time of the tool's machine and its day in UTC, for the record, the plans and the release check.
    It also holds the test clock ([check_library_profiles.md](check_library_profiles.md), "The test clock and the test-only switches").
*   `crates/gateway/src/health.rs` (Create): the five health types, each with its time limit and its outcome, and the read of the state before a step.
    Its unit tests cover a pass, a fail and a timeout of each against the test SSH server and a local listener.
    For `ssh_reconnect`, they also cover a server that resets the first connections and then accepts, one that resets every connection, another host key after a reset, a refused sign-in with one attempt, and a closed port.
    The test SSH server is in `crates/gateway/tests/support/ssh_server.rs`, shared with `gateway_tests.rs`, `ssh_tests.rs`, the unit tests of `main.rs` and `read.rs`, and those of `crates/range-test`.
*   `crates/gateway/src/unchanged.rs` (Create): the comparisons of `ports_unchanged` and `units_unchanged` as pure functions of two values, with the closed list of the ports and services that they leave out.
*   `crates/gateway/tests/gateway_tests.rs` (Create): cases: target not in scope.
    Non-approver approves.
    Second plan for a busy target.
    Record write fails before apply.
    Stop then resume.
    A declined plan that an approver then approves, before and after a restart.
    The cases are target not in scope, the host-key and helper-checksum cases of `scope_check` against a test SSH server, the approver key cases of `scope_check` (every key enrolled, a missing key, a revoked key still enrolled, a target with hardware keys only, an invalid approvers file on the target or on the tool's machine, a failed read), non-approver approves, the framing, no role, malformed requests and a failed record write.
    The cases of `check` against the test SSH server: a finding with its `items`, a clean target, a failed read (`check_failed`), a failed `os_release` read (`check_failed` with `no_distribution` on every check), a target of another distribution (the target line and its fingerprint, for `check`, `retest` and `fix_plan`), a refused host key, a refused helper checksum, a target not in scope, an empty scope file and a `target` that is not a string.
    The run cases: one connection and one `inspect batch` per target, the `run` and `read` lines, the `corr`, `profile` and `reads` of each line, the profile of the scope file and of the request, `profile_unknown` in `check` and `scope_check`, `config_invalid` and the deadline, `status` of a complete, running, stopped, interrupted and unknown run with the results of one target, the pages of a target of a hand-written record, `no_such_line`, a chain that breaks between two pages, `status` writing no line, a second `check` during a run, two `check` requests at once, and a `stop` during a run.
    The cases of `report`: the whole answer after a finding for both roles, a clean target, a target that was never checked, a target whose host key changed after its run, a target that the gate stopped, `not_in_scope`, `scope_file_invalid`, a `target` that is not a string, `record_unreadable`, and an answer that writes no line and connects to no target.
    The fix cases against the test SSH server and a fake executor on a Unix socket: non-approver approves, second plan for a busy target, record write fails before apply, a failed health check that reverses, connections reset after the apply that do not reverse the fix, passed health checks and a reverse, a plan that expires, a `fix_plan` with no finding and the `fix_plan` refusals.
    The settlement of a failed apply, with a fake target that keeps the used nonces: a request that ends before the helper starts, a late copy of the `apply`, an executor that answers `ok` to the `cancel` and uses nothing, a target that is not reachable and settles at a later start or by `fix_settle`, with a full standard error during the apply, a key that is revoked during the apply, no executor, and a lost reply.
    `fix_settle`: a plan that the target lists, a block that is not used or is held, a target that left the scope file, a request that comes too early, other requests for the plan during an attempt, another host key with its entry on standard error, a revoked key, a stopped gateway, nothing to settle and a name that nobody has.
    Unit tests cover the waits, the count, a failed write and a record that cannot be read.
    The `fix_plan` of a human-only check: `not_reversible` with the advice, `not_a_finding` at or above the fixed version, and `argument_not_in_file` with no connection.
    Stop then resume comes with `stop` and `resume`: a stop by an operator, the `stopped` refusals, a restart on the same record that is still stopped and a resume by an approver.
    A resume by an operator is refused and recorded.
    The end by SIGTERM and by SIGINT: the open count is in the record, the exit code is 0 and the gateway starts again on the record, and with nothing counted the end writes no line.
    A record that cannot be written, with a standard error that has no reader or is full: the end by SIGTERM still has the exit code 0.
    For the same two, a unit test of `main.rs` checks that the thread writes the count once the record is back.
    With a full standard error, it also checks that a thread that panics ends, and only after its wait of 2 seconds.
    A start with more plans that do not parse, more targets that the gate stops and more leftover files than the log has places: standard error has a line for each plan, and names every target and the number of errors of the sweep.
    The recovery gives one message with a line for each entry, also for a `cancel` that the executor refuses, a key that no approver has and a failed read whose text looks like an entry about another target.
    A start with a scope file or an approvers file that is not valid: standard error names its error once, and each target and plan with its reason.
    The end by SIGTERM while one target of the recovery hangs, with a full standard error: the message names the target that the gate stopped before.
    An unfinished action found at start: an apply intent with no outcome, settled `unknown` or `failed` from `nonce` and `pending`, and `unknown` for a target that is not reachable.
    `retest`: the answer before the run ends, a second `retest` and two at once, a `check` and a `stop` beside it, a restart and a failed record write during it, `config_invalid`, `report` and `fix_plan` after it, a weakness that returns after a fix (CUJ 5), with the exact batch, an `always` check on every target at each `retest` and a `findings` check only with a closed finding, an empty scope file, a package finding that `retest` reports until the version changes (CUJ 4), a check id with no built-in check (`skipped_checks`), a target that left the scope file (`skipped`), a target that fails the gate with and without a line in the record, `scope_file_invalid`, `retest` while stopped and `record_unreadable`.
    Another record at the path (an empty folder, an older copy, a foreign record): no operation writes to it, also not in the middle of a run or a fix, and the gateway goes on when the right folder is back.
    A last record file that cannot be written ends the start.
    The import of security data: the cases of [check_library_advisories.md](check_library_advisories.md), "Testing".
    The batch read of `read.rs` against the test SSH server: values, limits, framing, the old-helper fallback and its channel timeout, the deadline, a helper that exits 4 after whole entries, a channel open that the target never answers, the channel timeout and a channel that closes with no exit status.
    A command run whose channel open gets no answer is not started.

#### 6. `crates/executor/`

*   `crates/executor/Cargo.toml` (Create): crate definition, with the binary `seawall-executord`.
    It uses the `scope` and `read` modules of the gateway crate.
*   `crates/executor/README.md` (Create): the arguments of `seawall-executord`, the files of the crate, its test command, its design sections and that its socket is for the gateway only.
*   `crates/executor/src/main.rs` (Create): the service.
    Socket open to the gateway's user only.
    Runs the gate and then the helper's `apply`, `confirm` or `reverse` over SSH, as the executor bullet of "Processes on the tool's machine" says.
*   `crates/executor/tests/executor_tests.rs` (Create): runs `seawall-executord` in a temporary folder with a test SSH server on `127.0.0.1` that accepts only `seawall-write`.
    Cases: connection from another user refused, the socket mode 0666, unknown operation refused, a malformed request, a line over 64 KiB, a target not in scope, a missing scope file, a missing write key and an unknown `--gateway-user`.
    `apply` (each step type, with and without a guard delay), `confirm` and `reverse` run the gate command and then the exact mode command.
    After two reset connections, `confirm` and `reverse` still answer `ok` and run each command once.
    An `apply` whose connection is reset connects once, gives `unreachable` and runs no command.
    A `confirm` with no exit status after two resets names the attempts to connect in its `detail`.
    A host key mismatch, a helper checksum mismatch and a gate exit 1 run no mode command.
    Mode exits 1, 2, 3 and 64 and a mode channel with no exit status give `mode_failed`, `mode_failed_changed`, `plan_in_use`, `helper_refused` and `no_result`.

#### 7. `crates/cli/`

*   `crates/cli/Cargo.toml` (Create): crate definition.
*   `crates/cli/README.md` (Create): the files of the crate, its test command, its design section and a link to `docs/agents.md`.
*   `crates/cli/src/` (Create): the command line.
    `main.rs` holds the parser and the dispatch, and each command group has its file in `src/commands/`.
    Setup and record: `init` (creates the installation identifier and the two SSH key pairs, each readable only by its service user), `key create` and `key show` (the approver's signing key, in `src/commands/key.rs`), `probe key` (the gateway's SSH key for the probe, [domain_assessment.md](domain_assessment.md), "The probe key writer"), `scope check`, `evidence verify`, `evidence export <dir>`, `evidence anchor <file>`.
    Checks: `check [--target <name>]`, `status`, `report [--target <name>]`.
    Domains: `discover <domain> [--wait]`, in `src/commands/discover.rs`, and `domain hosts <domain>`, in `src/commands/domain.rs` ([domain_assessment.md](domain_assessment.md), "Command line").
    Fixes and control: `fix plan <target> <check> [<argument>]`, `fix approve <plan>...`, `fix export <plan>... --out <folder>`, `fix manual <plan>`, `fix reverse <plan>`, `fix settle <target>`, `retest`, `stop`, `resume`, `uninstall`.
    Security data: `advisories import`, `advisories status`.
    Models: `model statement`.
    Page: `web`.
    Every command accepts `--json`.
    The commands work as follows:
    *   Output.
        Without `--json`, the result goes to standard output in lines, an error goes to standard error as `seawall: <text>`, and the last line of standard output is `fingerprint: <fp>` or `fingerprint: unknown`.
        With `--json`, a global flag that goes before or after the command words, standard output is one JSON object on one line with `ok`, `error` (a reason or null), `detail` (text or null), the fields of the command and `fingerprint` (null when unknown).
        The exit code is 0 when the command did what it asked and, for `scope check`, `check`, `retest` and `status`, every result is `clean` (for `scope check`, with no approver key finding), for `report` the answer's `exit` is 0, for `discover` the run started or, with `--wait`, completed in its time with every check `clean`, for `domain hosts` the record has a host of the domain, and for `advisories import` and `advisories status` every release has data that is not stale.
        It is 2 for a usage error, and 1 otherwise.
    *   `init [--etc <dir>] [--keys <dir>] [--record <dir>] [--gateway-user <name>] [--executor-user <name>]`, with the defaults `/etc/seawall`, `/var/lib/seawall/keys`, `/var/lib/seawall/record`, `seawall-gw` and `seawall-exec`.
        It looks up both users first.
        It refuses with `already_initialised`, and changes nothing, when `<etc>/installation`, `<keys>/gw`, `<keys>/exec`, `<keys>/read.pub` or `<keys>/write.pub` exists, so it never replaces a key.
        It creates `<keys>/gw/read` (folder 0700, file 0600, owner the gateway user and its primary group) and `<keys>/exec/write` (the same modes, owner the executor user): unencrypted Ed25519 keys in the OpenSSH format with the comments `seawall-read` and `seawall-write`.
        Their public lines go to `<keys>/read.pub` and `<keys>/write.pub` (0644) for the targets.
        Last, a random UUID version 4 goes to `<etc>/installation` (0644), the value of the gateway's `--installation`.
        A failed step removes what the run created.
        It prints `installation:`, `read key:` and `write key:` (JSON `installation`, `read_key`, `write_key`) and the fingerprint of the record folder, 64 zeros when the folder is missing.
        It writes no record line.
    *   `scope check [<name>] [--socket <path>]`, default `/run/seawall/gateway.sock`, sends `scope_check` to the gateway and prints `<name> <state> [<reason>]` for each target and the response's fingerprint.
        After a target's line, it prints one line for each approver key finding: `<name> key_missing <key id>`, `<name> key_revoked <fingerprint>`, `<name> target_approvers_invalid <reason>` and `<name> approver_keys_unread <error>`, with the detail after `approvers_file_invalid`.
        The exit code is 0 only when every target is `clean` and no such line is printed.
        An `approver_keys` that is neither null nor an object of the gateway's form is `bad_response`.
        The write has a timeout of 60 seconds and the read one of 1260 seconds, which assumes at most 20 targets at two calls of the gateway's 30 seconds each, plus a minute.
        A refusal prints `scope check refused: <reason>`.
        A failed connection or a timeout is `gateway_unreachable`, and a response that is not of the gateway's form is `bad_response`.
        With `--json`, the output is the gateway's response with any missing `error`, `detail` and `fingerprint` set to null.
    *   `evidence verify [--record <dir>]` checks the chain and prints `record: whole`, or the reason `record_io`, `record_malformed` or `record_broken` with the file and line.
        `evidence verify [--anchor <file>] [--content <dir> --manifest <file>] <record>` checks a copy of a record, or a whole audit folder, and reads nothing else.
        It prints one line for each of the checks `chain`, `anchor`, `manifest` and `content`, or the first that failed as `<check>: <reason>`.
        Without `--manifest`, a folder with no record file, or with an entry `manifest.json` or `record`, fails with `record_missing`, so the audit folder given as `<record>` never passes.
        With `--manifest`, an anchor that is a file of the audit folder fails with `anchor_inside`, also under another path, because it proves nothing.
        A copy of such an anchor cannot be found.
        `scripts/verify_chain.py --anchor` checks the chain and the anchor with Python alone.
    *   `evidence export <dir> [--record <dir>]` creates `<dir>` (0700), which must not exist (`export_exists`), copies the record files byte for byte and checks the copy.
        It prints `exported <n> files to <dir>` (JSON `dir`, `files`) and the fingerprint of the copy.
        A copy that does not verify is removed.
    *   `evidence anchor <file> [--record <dir>]` checks the chain and writes the last fingerprint and a line feed to `<file>.tmp`, then renames it over `<file>`, so an old anchor is replaced whole or not at all.
        A record that does not verify writes nothing.
        It prints `anchor: <file>` (JSON `anchor`).
    *   The evidence commands and the fingerprint of `init` read the record folder themselves and check it once more after 100 ms when the first check fails, since the gateway can be in the middle of an append.
        `evidence verify <record>` reads a copy, which nobody appends to, and checks it once.
        The gateway operation `evidence_export` stays `not_available` until a later task.
    *   `check [--target <name>] [--profile <name>] [--socket <path>]`, default `/run/seawall/gateway.sock`, sends `{"op":"check"}`, with `target` and `profile` when given.
        The gateway answers at once, within a read timeout of 60 seconds and a response line of at most 1 MiB, and the command prints `run: <corr>`.
        It then sends `{"op":"status","corr"}` at once and every 2 seconds, each on its own connection with a read timeout of 600 seconds and a response line of at most 1 MiB, and prints each target's line when the target is done: `<target> <profile> clean=<n> finding=<n> check_failed=<n> not_checked=<n>`, with the reason of `no_checks` after the counts when it is not null, `<target> <profile> <gate state> <reason>` for a target that the gate stopped, `<target> <profile> partial clean=<n> ...` with the four counts for a target that is `partial`, or `<target> <profile> <progress>`.
        After the line of a target with `checks_without_rule`, it prints `<target> <n> checks of the library have no rule for this release`.
        For a target with `clean_with_left_out`, `<target> <n> of the clean checks left out folders` follows.
        When the run has ended, it reads the pages of `status` with `results` for each target that is done or `partial`, with a response line of at most 25 MiB, and prints `<target> <check> <state> [<reason>]` for each entry, with `-` for the null `check` of a gate entry or a target line, then the last fingerprint.
        A clean check whose scan left out folders names them after the state: `<target> <check> clean, without /srv/data`.
        An answer to `status` has a string `corr` and `state`, `exit` 0 or 1, `targets` objects with a string `target` and `progress`, and entries with a string `target`, a string or null `check`, a string `state` and a string or null `reason`.
        `results` is passed through.
        The number of lines of a target is fixed before the second page, from its `counts`, and is at most 10,000.
        Each page must repeat `from`, hold a line when `next` is set, have `next` right after its lines, and hold no fingerprint that came before.
        Else the answer is `bad_response`, so a gateway cannot make the loop endless.
        The pages of a run have 3600 seconds plus 600 per target, and then end with `run_timeout`.
        As text, the command prints and drops each page.
        With `--json`, it prints one object at the end, with `corr`, `state`, `exit`, `targets` and `lines`.
        A refusal prints `check refused: <reason>`, and `run_in_progress` names the running run and `status --run`.
        A refusal with no fingerprint prints `fingerprint: unknown`.
        After the run starts, a failed `status` names the run.
        Only `gateway_unreachable` and `run_timeout` say that the run can still be going.
        A failed request for the results says that the run has ended.
        The command follows a run for at most 3600 seconds per target plus 120 seconds, and then ends with `run_timeout` and names the run.
        The exit code is the run's `exit`.
    *   `status [--record <dir>] [--scope <file>]` reads the record folder itself, not the socket.
        It checks the chain and reads the lines in one pass with `read_chain`, and once more after 100 ms when the first read fails.
        It keeps the latest line, in record order, of each pair of target and check id among the lines with kind `check`, component `gateway`, action `check` or `retest`, a string `target` and a string `outputs.check`, so a weakness that `retest` finds again shows (CUJ 5).
        The target line counts as the pair of the target and `-` until a later check line of that target replaces it.
        The line of a check that runs on every release of a distribution, by the built-in library, does not replace it.
        When the library does not load, no line does.
        Gate lines, `scope_check` lines, the check lines of `fix_plan` and refusals do not count.
        A target had a full check when a run of `check` with a `complete` line gave it, under the run's `corr`, check lines and no target line.
        A run that is stopped or has no end line gives none, and neither does a run of `retest`, also when it goes beside a run of `check`.
        A gate line after a full check does not end it, and a later complete run with the target line does.
        Each target without a full check that has a kept line, or that `outputs.targets` of the `started` line of a `check` or `retest` run names, gets the line `<target> - not_checked no_complete_run`, unless it shows its target line.
        So a target that the gate stopped, or that a stopped run never reached, is not left out.
        No record line stands behind this line, so its `seq` and `time` are null.
        The command takes the target names from the scope file: `--scope`, or `/etc/seawall/scope.toml` with the default record folder.
        With another `--record` and no `--scope` it reads none, because the scope file of this installation says nothing about the record of another one.
        A target that the file does not hold gets `<target> - not_checked not_in_scope` in place of its target line or `no_complete_run`, and none of its lines counts for the exit code.
        So a target that a run named once does not keep the exit code at 1 after it leaves the scope file.
        With no scope file to read, or one that cannot be read, every target counts.
        For a file that cannot be read, also a missing one, the text line `scope file unreadable: <detail>` and the JSON key `scope_error` give the reason.
        The command does not compare the profile or the host of a run as `report` does, and a target that no run named is not shown.
        Exit 0 says nothing about such a target, also with an empty record, and `report` lists every target of the scope file.
        It prints `<target> <check> <state> [<reason>]` for each pair, sorted by target and then check id, with `outputs.reason` as the reason, and the last fingerprint of the record read (JSON `checks`, each with `target`, `check`, `state`, `reason`, `seq` and `time`, with `check` null for a target line, for `no_complete_run` and for `not_in_scope`, and `scope_error`).
        Before the first line of a target, it prints `<target> <n> checks of the library have no rule for this release` when the newest kept line with a known release has `checks_without_rule` (JSON `checks_without_rule`, target to number, only when a target has one).
        A target that is not in the scope file has no number.
        A clean check whose scan left out folders names them as in `check`, and its JSON entry has `left_out` with `folders` and `more`.
        A record that does not verify gives a reason of the record and no state.
        The exit code is 0 when every pair that counts is `clean`, also with no pair, and 1 otherwise, so also for `no_complete_run`.
        `status --run <corr> [--results --target <name>] [--socket <path>]` sends one `status` request to the gateway instead and prints `run <corr> <state>`, the target lines of `check`, the result lines of the target with `--results`, and the fingerprint.
        With `--results`, it reads every page.
        When the first page says `running`, it stops at the number of lines that this page counts.
        Its exit code is the run's `exit`, and a refusal such as `unknown_run` exits 1.
        `--run` with `--record` is a usage error.
    *   `report [--target <name>] [--socket <path>]`, in `crates/cli/src/commands/report.rs`, sends `{"op":"report"}`, with `target` when given, with a read timeout of 60 seconds and a response line of at most 16 MiB.
        For each target it prints `<target> <profile> clean=<n> finding=<n> check_failed=<n> not_checked=<n> time=<time>`, or `<target> <profile> <state> <reason> time=<time>` for a target with `no_checks`, with `-` for a null profile and time.
        For a target with `checks_without_rule`, the line of `check` with the number follows.
        Then it prints `<target> <check> rank=<n> items=<n>` for each finding, `<target> <check> clean, without <folders>` for each entry of `left_out`, `<target> exposure <exposure>` with the four counts for each exposure by rank, and `<target> area <area>` with the four counts for each area by name, and last the fingerprint.
        Only a run with the profile that the scope file gives the target counts, so a `check --profile` with another profile changes nothing here.
        A finding that was fixed after the run still shows until the next `check`, and a weakness that `retest` found again after the run does not show until then.
        `status` without `--run` shows it, because it also counts the lines of `retest`.
        A refusal prints `report refused: <reason>`, and an answer that is not of the gateway's form is `bad_response`.
        With `--json`, the output is the gateway's answer.
        The exit code is the answer's `exit`.
    *   The fix and control commands are in `crates/cli/src/commands/fix.rs` (`fix plan`, `fix approve`, `fix reverse` and `fix settle`) and `crates/cli/src/commands/control.rs` (`stop` and `resume`).
        Each takes `--socket <path>`, default `/run/seawall/gateway.sock`, sends one request through the exchange of `scope check` and follows its rules for `ok`, `error`, `fingerprint`, `gateway_unreachable` and `bad_response`.
        The write has a timeout of 60 seconds, and a response line over 1 MiB, or over 25 MiB for `fix plan`, is `bad_response`: the longest lines of a check and of the checks that it requires, plus 1 MiB.
        The command line checks neither a plan id nor a check id, and the gateway refuses a bad one (`unknown_plan`, `unknown_check`).
        It checks no role either: the gateway refuses with `not_allowed`.
        After a timeout, the text of `gateway_unreachable` says that the gateway can still be running the request and that the record shows the lines that it wrote, and for `fix approve`, `fix reverse` and `fix settle` that the plan can still be running and that the plan id's `outcome` line gives its end.
    *   `fix plan <target> <check> [<argument>]` sends `{"op":"fix_plan","target","check","argument"}`, with `argument` null when it is left out.
        A finding is one target, one check id and one argument, the three fields of `fix_plan`.
        Its argument is the `key` of an item of the finding in `seawall check --json`, left out when the key is the name of the fact.
        The read has a timeout of 720 seconds: one check and the checks that it requires take at most 13 calls of 30 seconds and a `scan` of 270 seconds, 660 seconds, and the rest is margin.
        An accepted response has a `fingerprint`, `lines` in the form of `check`, and `plan` with a string `plan_id`, `check`, `step` and `expires`, a string or null `argument`, `params` an array of strings, a bool `reachability_affecting`, `guard_delay` an integer or null, and `health` an array of objects with a string `health` and a string or null `argument`.
        The command makes the checks of `fix approve` on the plan block, which must also name the target of the command line.
        A block that fails one is `bad_response` or `recipe_mismatch`: the command prints the check lines and no fix card, and `detail` has the plan id, because the plan stays pending and keeps the target busy.
        Otherwise it prints the check lines of `lines`, the fix card of the block ([check_library.md](check_library.md), "Approver-signed plans"), a line with the command `seawall fix approve <id>` for an approver, and the fingerprint line.
        [docs/agents.md](../agents.md), "seawall fix plan", lists the rows of the card.
        With `--json`, the output is the response with `target` added and any missing `error`, `detail` and `fingerprint` set to null, without the card text.
        Exit 0 when the gateway made a plan.
        `not_a_finding` prints the check lines of `lines`, then `fix plan refused: not_a_finding`, exit 1.
        `not_reversible` prints the check lines of `lines`, then `advice: <detail>`, then `a person must fix this: seawall applies no fix for a human-only check`, then the fingerprint line, and `fix plan refused: not_reversible`, exit 1.
        `fix_not_yet_available` prints the same lines, with `a person must fix this: seawall does not apply this fix yet` in place of the line on a human-only check, exit 1.
        A response of either reason with no string `detail` prints no `advice:` line.
        `argument_not_in_file` and `plan_id_failed` print the check lines when the response has them.
        Every other refusal prints `fix plan refused: <reason>`, exit 1.
    *   `fix approve <plan>... [--key <file>] [--signer ssh-keygen] [--signatures <folder>]` and `fix export <plan>... --out <folder>` are in `crates/cli/src/commands/approve.rs`.
        Both first send `{"op":"plan_show","plan_id"}` for each plan, check that the block's SHA-256 is `block_sha256` and that the block names the plan id and the target.
        The check that the answer names must be the one of the block's finding.
        The signature does not cover the health checks, which come from the gateway, so they must be those of the block's step.
        The guard delay must fit the step, `found_at` must be missing, null or a UTC time, and `declined_before` must be missing, null or of its form.
        Any other value is `bad_response`, before the fix card.
        A plan whose `state` is not `pending` is `plan_not_pending`, also before the card.
        A block whose `recipe` is not the checksum of the command's own recipe for any family of distributions is `recipe_mismatch`, also before the card.
        When `fix approve` signs itself, it then reads the key file, shows the fix card of each plan on `/dev/tty` and asks there for the decision ([check_library.md](check_library.md), "Approver-signed plans").
        Enter ends with `not_approved`, and `d` declines the plan as `fix decline` does and ends with `declined`.
        Both have exit 1, and nothing is signed or approved.
        With `--signatures`, and in `fix export`, there is no question, and the card goes to standard output, or to standard error with `--json`.
        `fix export` then writes each block to `<folder>/<plan id>.plan`.
        `fix approve` takes one armored SSHSIG with the namespace `seawall-plan` for each block: signed with the key file (`--key`, default `~/.config/seawall/approver_ed25519`), signed by `/usr/bin/ssh-keygen -Y sign` (`--signer ssh-keygen`, for a hardware key), or read from `<folder>/<plan id>.plan.sig` (`--signatures`).
        The first two need a terminal as standard input and a `/dev/tty` that opens (`terminal_required`), and refuse a key file without a passphrase (`key_not_locked`).
        `ssh-keygen` gets no ssh-agent and no askpass program.
        Then it sends `{"op":"fix_approve","plan_id","signature"}` for each plan in order and stops at the first plan that does not end `applied`.
        [docs/agents.md](../agents.md) gives the output and the refusals.
        `fix reverse <plan>` sends `{"op":"fix_reverse","plan_id"}`.
        `fix approve`, `fix export` and `fix reverse` are for a person in the approvers group.
        The read timeouts are 670 seconds for `fix approve` (the state before the step 110, an executor request of at most 180 seconds for `apply`, `ssh_reconnect` 20, the checks that compare the target 120, and 180 for `confirm` or `reverse`, 610 in all, plus a minute, while the state before the step, a failed apply and its settlement take at most 560) and 300 seconds for `fix reverse` (one executor request of at most 180 seconds), so the gateway answers first.
        An accepted response has a `fingerprint`, a `plan_id`, a `target` and a `state`, and for `fix approve` `health`, an array of objects with a known health type as `health`, a port, `unit <unit>` or null as `argument`, a bool `passed` and a `reason` when `passed` is false.
        An `item` is null, absent or 1 to 300 characters: letters, digits, `@`, `.`, `_`, `:`, `/`, `\`, `-` and single spaces between words.
        The response of `fix approve` can also have `reason` and `cancel_error`, each in the form of a refusal reason, and `wait_until`, a UTC time.
        Each string that the command prints has a closed form, so a line break or a control character in it is `bad_response`.
        An error does not print the value.
        They print `plan: <id>`, `target: <name>`, `state: <plan state>` and, for `fix approve`, one line `health <type> [<argument>] passed` or `health <type> [<argument>] failed <reason> [<item>]` for each health check that ran.
        For a plan that ended `unknown`, `fix approve` then prints one line `what to do: <text>`: what to repair or until when to wait, and then `seawall fix settle <target>`, or `seawall fix reverse` first when the target can hold the step.
        Only a machine with a new host key needs a restart of the gateway.
        [docs/agents.md](../agents.md), "seawall fix approve", has the text for each `reason` and `cancel_error`.
        Exit 0 only for state `applied` (`fix approve`) or `reversed` (`fix reverse`).
        Any other state exits 1 with `<command>: plan <id> ended <state>` on standard error.
        `record_failed` with `plan_id` and `state` prints `plan:` and `state:`, then the refusal, exit 1.
        For `fix approve` with the state `unknown`, a line `what to do first:` about the write of the record and the line `what to do:` follow `state:`.
    *   `fix decline <plan>` is in `crates/cli/src/commands/decline.rs`, for a person in the approvers group.
        It needs a terminal (`terminal_required`, before any request) and no key.
        It sends `plan_show`, makes the checks of `fix approve`, shows the fix card on `/dev/tty` and asks there for the reason.
        No option gives the reason, and none leaves the question out.
        Then it sends `{"op":"fix_decline","plan_id","reason","commands_sha256"}` with a read timeout of 60 seconds for one record write.
        It prints the commands by hand only after an accepted answer, because a change by hand beside a plan that can still run spoils the saved state.
        `commands_sha256` is the SHA-256 of that text, made before the request.
        A plan that is already `declined` gets the commands again with exit 0 and no `fix_decline`, so a second run settles a lost answer.
        For any other state it sends nothing and exits 1.
        [docs/agents.md](../agents.md), "seawall fix decline", gives the reasons.
    *   `fix manual <plan>` is in `crates/cli/src/commands/manual.rs`.
        It sends the same `plan_show`, makes the same checks and prints the change of the plan as commands for a person ([check_library.md](check_library.md), "The Rust helper").
        An operator can run it, because it approves nothing and changes nothing.
    *   `fix settle <target>` sends `{"op":"fix_settle","target"}`, for an operator or an approver.
        The read timeout is 390 seconds: 60 for the read of the record, 270 for the steps and a minute.
        It prints `plan:`, `target:` and `state:` for each plan and, for one that is still `unknown`, the line `what to do:` of `fix approve`.
        After `record_failed`, a plan with neither `reason` nor `listed` has the advice to run the command again.
        A plan in `reverse_failed` gets the same lines, with the advice to run `seawall fix reverse`, and to restart the gateway when that changes nothing.
        Exit 0 when no plan of the target is `unknown` or `reverse_failed`, also when there was nothing to settle, else 1.
        `settle_wait` prints `next try: <time>`, exit 1.
    *   `stop` sends `{"op":"stop"}` and `resume`, for a person in the approvers group, sends `{"op":"resume"}`, each with a read timeout of 60 seconds for one record write.
        An accepted response has a `fingerprint` and a bool `stopped`.
        They print `gateway: stopped` or `gateway: running` from `stopped`, exit 0.
        A refusal, `not_allowed` for an operator's `resume` included, exits 1.
    *   `retest [--socket <path>]` asks for the checks of "Re-test", the `always` checks included.
        It sends `{"op":"retest"}` through the exchange of `scope check`, with a write timeout of 60 seconds, a read timeout of 600 seconds, because the gateway reads its record first, and a response line of at most 1 MiB.
        An accepted response has a `corr` or null, `targets`, `skipped`, an array of strings, and `skipped_checks`, an array of objects with a string `target` and `check`.
        With a `corr`, it follows the run and reads the pages as `check` does, and prints nothing before the run has ended.
        It prints the result lines of `check`, then `skipped: <name>` for each skipped target, `skipped check: <target> <check id>` for each entry of `skipped_checks`, and the fingerprint of the last result line.
        A refusal prints `retest refused: <reason>`.
        With `--json`, it prints one object with `lines`, `skipped` and `skipped_checks`.
        It adds `corr` and `state` when the run did not complete or an error came after its start, and standard error then names the run.
        Exit 0 when the run completed and every entry is `clean`, also with no entry, else 1, so the unit of the timer fails (CUJ 5).
        An open finding that only a person can fix gives exit 1 at every run until that person fixes it.
    *   `advisories import [--socket <path>]` and `advisories status [--socket <path>]`, in `crates/cli/src/commands/advisories.rs`, import the security data of the distributions and show its age ([check_library_advisories.md](check_library_advisories.md), "Import").
        `status` sends `{"op":"advisories_status"}`, with a read timeout of 60 seconds.
        `import` sends `{"op":"advisories_import"}`, with a read timeout of 600 seconds, and after an accepted answer the request of `status` on a second connection.
        A response line is at most 1 MiB.
        An accepted answer to either operation can come without a `fingerprint`, and the last line is then `fingerprint: unknown`.
        `import` prints `<release> import <result>` for each release, with ` older_than=<time>` when older data replaced newer data.
        Then both print `<release> <fresh, stale or missing> source=<source> data_time=<time> age_hours=<n>` for each release, with `-` for the values of a release without data.
        With `--json`, `status` prints the gateway's answer, and `import` prints `imports`, the releases of the first answer, and `releases`, those of the second.
        When the second request fails, the lines of the import stay, `releases` is null, and standard error says that the import ended.
        A refusal prints `advisories import refused: <reason>` or `advisories status refused: <reason>`, and an answer that is not of the gateway's form is `bad_response`.
        Exit 0 only when every release of the last answer has data that is not stale.
    *   `model statement [--config <file>]`, in `crates/cli/src/commands/model.rs`, prints what the programs of Seawall can send ([models_local_operation.md](models_local_operation.md), "The egress statement").
        It uses no socket and reads no record.
        Exit 0 when the settings file is missing or valid, and 1 with `config_invalid` otherwise.
*   `crates/cli/src/commands/web.rs` (Create): `web`, which serves the page of `crates/web` to the person who started it.
    It has no option, so nobody can choose another address, port or folder.
    It refuses with `is_root`, `page_missing`, `user_check_failed` or `bind_failed`, each with exit 1.
    It prints the address, says to copy it and not to click it, and starts no browser.
    A browser that it starts has the address in the list of processes, which every user can read.
    Enter makes a new address and ends the session.
    It passes the paths of the installation for the record, the scope file and the socket of the gateway.
    It runs until a signal ends it, so a run that started prints no fingerprint line.
    That is the one exception to the output rule.
    With `--json`, it prints its one object at the start, does not read the input, and writes a later message to standard error.
*   `crates/cli/src/commands/target.rs` (Create): `target setup <name> [--scope <file>] [--keys <dir>] [--out <dir>]`.
    It writes `<name>.setup` for a target of the scope file, never over an existing file, and prints the fingerprint of the read key.
*   `crates/cli/src/commands/uninstall.rs` (Create): `uninstall [--root <dir>]`.
    It runs as root on the tool's machine.
    `--root`, default `/`, goes before every path and to `userdel --root` and `groupdel --root`, for tests only, since `systemctl` and `chown` still act on the live host.
    With `--root /` and an effective user that is not root, it refuses with `not_root` and changes nothing.
    It first reads the scope file and the record when they exist: the target names, each `placed` line with no later `removed` line of the same `target` and `corr`, and each open plan.
    A plan is open when its last state in the fold of `crates/web` is applying, reverse due, reversing, reverse failed or unknown, as for the gateway's recovery.
    A record or a scope file that cannot be read is named in the output and does not stop the run.
    Then `systemctl disable --now seawall-fetch.timer` and `systemctl stop seawall-fetch.service`, when their unit files exist, so no download writes to a folder that goes.
    `systemctl reset-failed seawall-fetch.service` follows, because systemd lists a failed download until the next start of the machine.
    An error of this call does not stop the run.
    Then `systemctl disable --now` each of `seawall-retest.timer`, `seawall-gatewayd.service`, `seawall-lookupd.service` and `seawall-executord.service` whose unit file exists, and `systemctl stop seawall-retest.service` when its unit file exists, so no process of `seawall-retest` stays for `userdel`.
    Then it removes, when they exist: the seven unit files and `systemctl daemon-reload`, `/etc/seawall/`, the files `/var/lib/seawall/keys/gw/probe` and `/var/lib/seawall/keys/probe.pub` of `probe key`, `/var/lib/seawall/keys/`, the security data in `/var/lib/seawall-feed/` and `/var/lib/seawall/advisories/`, `/etc/sysusers.d/seawall.conf`, the users `seawall-retest`, `seawall-exec`, `seawall-gw`, `seawall-lookup` and `seawall-feed` (`userdel`), the groups of those names that `/etc/group` still lists and the groups `seawall-operators` and `seawall-approvers` (`groupdel`), then `/usr/local/bin/seawall-fetch`, `seawall-gatewayd`, `seawall-lookupd`, `seawall-executord` and `seawall` last.
    Something other than a file or a link at the name of a probe key file goes with the key folder.
    A user or group exists when `/etc/passwd` or `/etc/group` under the root names it.
    It keeps `/var/lib/seawall/record/` (CUJ 6), and `/var/lib/seawall/content/` when it exists.
    Before the `userdel` and `groupdel` calls, while one of the tool's users or groups still exists, it gives both folders to root with `chown -R 0:0`, so a user or group that later gets a freed id cannot read it.
    Output: `removed <path>`, `removed user <name>` or `removed group <name>` for each item in order, or `nothing to remove`, then `kept <record folder>` with ` owner root` on a run that ran the chown, the same line for the content folder when it exists, the `placed` lines, the target names, one warning for each open plan and the target commands.
    The warning is `warning: plan <plan id> on <target> is not settled. Its step can still be in force, and the commands below remove its undo`.
    The output comes from a second read of the record, after the units have stopped or a step failed, because the gateway can start a plan until it stops.
    When the second read fails, the `placed` lines are those of the first read.
    The open plans are then those of the first read and those in the lines before the failure, and one more warning follows them: `warning: the record cannot be read to its end, so it can hide an open plan. Look for open plans on each target`.
    The target commands, in this order:

    ```text
    for name in fix-ssh fix-account fix-firewall check files check-root read-ssh read-firewall; do systemctl disable --now seawall-$name.socket; done
    while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-fix-*@*.service' | grep -q .; do sleep 1; done
    /usr/local/sbin/seawall-helper inspect pending
    systemctl --no-pager --full list-timers 'seawall-reverse-*' 'seawall-undo-ssh@*' 'seawall-undo-firewall@*'
    # Undo each listed plan that must not stay: /usr/local/sbin/seawall-helper reverse <plan id>
    # WARNING: a plan with a timer still waits for its confirm. The next command stops its automatic undo, so its step then stays
    systemctl stop 'seawall-reverse-*.timer' 'seawall-undo-ssh@*.timer' 'seawall-undo-firewall@*.timer'
    while systemctl list-units --plain --no-legend --state=activating,active,deactivating 'seawall-reverse-*.service' 'seawall-undo-ssh@*.service' 'seawall-undo-firewall@*.service' | grep -q .; do sleep 1; done
    for name in guard-ssh guard-firewall; do systemctl disable --now seawall-$name.socket; done
    systemctl stop 'seawall-check@*.service' 'seawall-files@*.service' 'seawall-check-root@*.service' 'seawall-read-ssh@*.service' 'seawall-read-firewall@*.service' 'seawall-guard-ssh@*.service' 'seawall-guard-firewall@*.service'
    systemctl disable seawall-firewall.service
    userdel seawall-read
    userdel seawall-write
    userdel seawall-check
    userdel seawall-files
    userdel seawall-read-ssh
    userdel seawall-read-firewall
    userdel seawall-fix-firewall
    rm -f /usr/local/sbin/seawall-helper /etc/sudoers.d/seawall /etc/systemd/system/seawall-check.socket /etc/systemd/system/seawall-check@.service /etc/systemd/system/seawall-files.socket /etc/systemd/system/seawall-files@.service /etc/systemd/system/seawall-check-root.socket /etc/systemd/system/seawall-check-root@.service /etc/systemd/system/seawall-read-ssh.socket /etc/systemd/system/seawall-read-ssh@.service /etc/systemd/system/seawall-read-firewall.socket /etc/systemd/system/seawall-read-firewall@.service /etc/systemd/system/seawall-fix-ssh.socket /etc/systemd/system/seawall-fix-ssh@.service /etc/systemd/system/seawall-fix-account.socket /etc/systemd/system/seawall-fix-account@.service /etc/systemd/system/seawall-fix-firewall.socket /etc/systemd/system/seawall-fix-firewall@.service /etc/systemd/system/seawall-guard-ssh.socket /etc/systemd/system/seawall-guard-ssh@.service /etc/systemd/system/seawall-undo-ssh@.service /etc/systemd/system/seawall-guard-firewall.socket /etc/systemd/system/seawall-guard-firewall@.service /etc/systemd/system/seawall-undo-firewall@.service /etc/systemd/system/seawall-firewall.service /etc/systemd/system/nftables.service.d/00-seawall.conf /etc/systemd/system/nftables.service.d/seawall.conf /etc/systemd/system/nftables.service.d/seawall-path.conf /etc/seawall-target/.lock
    systemctl daemon-reload
    rm -rf /run/seawall-target /etc/seawall-target/login /var/lib/seawall-read /var/lib/seawall-write
    rm -rf /etc/seawall-target/nftables /etc/seawall-target/root
    rm -rf /var/lib/seawall-target
    rm -rf /var/lib/seawall-pending
    ```

    JSON: `removed`, `kept` (`{"path","owner_root"}`), `kept_content` (the same form, or null without the folder), `placed`, `targets`, `open_plans` (a list of `{"plan_id","target"}`), `target_commands`, `record_error` and `scope_error`.
    A failed command or removal stops the run with `uninstall_failed`, exit 1, after the lines of what it removed so far, the `placed` lines, the target names, the warnings and the target commands, with the same JSON keys but `kept` and `kept_content`.
    A second run goes on from there.
    The last line is the fingerprint of the record, or `fingerprint: unknown`.
*   `crates/cli/tests/cli_tests.rs` (Create): runs `seawall` in a temporary folder against a record written with the evidence crate and a fake gateway socket: the files, modes and owners of `init`, a second `init`, an unknown user, the rollback and a broken record.
    The `scope check` responses of the gateway, with a missing and a revoked approver key, no gateway and a bad response.
    A whole, broken, missing and empty record for `evidence verify`, the copy and its refusals for `evidence export`, and `evidence anchor` checked with `scripts/verify_chain.py --anchor`.
    `evidence verify` on the sample audit folder: whole, without content, with a failure of each check, given as the record itself, and from inside the folder with an empty environment.
    Checks: the `check` responses of the gateway with all lines clean, a finding and a gate entry, `--target`, a refusal, no gateway, a bad response and a response over 1 MiB.
    `report` of several targets in text and `--json`, `--target`, a refusal, no gateway and malformed answers.
    `status` on a record from the evidence crate where a later run changes a state, with lines that do not count, all clean, with only `retest` lines, with targets that have left the scope file, empty, broken and missing, each in text and `--json`.
    Fixes: against the fake gateway, with the request line that it got, `fix plan` with a guard delay, with an argument and no guard delay, `not_a_finding`, `not_reversible` with and without `detail` and with `--json`, the refusals `stopped` and `target_busy`, no gateway and a bad response.
    `fix approve` `applied`, `reversed` after a failed health check, `unknown` with its advice, also for the response that a unit test of the gateway builds, the refusals `not_allowed`, `stopped` and `plan_expired`, and `record_failed` with `plan_id` and `state`.
    `fix approve` on a pseudo-terminal, with `tests/support/terminal.py`: a locked key, a wrong passphrase, Ctrl-C, an open key, a `.pub` file, and `--signer ssh-keygen` with a key path that is a symbolic link, and with an ssh-agent and an askpass program that must not sign.
    The fix card of each of the three fixes there is compared with a saved file, with Enter as the answer.
    The other answers to its question are tested too, with two plans, a key pressed too early and Ctrl-C.
    A plan that is applied already gets no fix card in `fix approve` and `fix export`.
    A passphrase on a pipe is `terminal_required` with no request, and so is a run without a controlling terminal.
    `fix reverse` `reversed`, `reverse_failed` and the refusals `not_allowed` and `plan_not_applied`.
    `fix settle` with the response that a unit test of the gateway builds, and with nothing to settle.
    `stop` and its `record_failed`, `resume` and its `not_allowed`.
    `check`, `retest` and `status --results` with one page and with three, with pages that do not fit, with a count over the limit and with a second page that fails.
    `retest` all clean, with nothing to check, a finding, only a human-only finding, `skipped` and `skipped_checks`, a run that did not complete, a refusal, no gateway and a bad response, and `status` with a `retest` line that changes a state.
    `advisories status` and `advisories import` with fresh, stale and missing data, and `advisories import` with unchanged, older and refused data and with a second request that fails, each with a refused request, no gateway and a bad response.
    `uninstall --root <temporary folder>` with every item laid out, a fake `etc/passwd` and `etc/group`, and stubs of `systemctl`, `chown`, `userdel` and `groupdel` first on `PATH` that log their arguments: the removed items and their order, the logged commands, the kept record and content folder given to root, the `placed` lines, the target commands, and a second run that removes nothing and runs no command.
    Also a record with a plan in each open state and settled ones, for the warnings of a failed run and of a whole one.
    Also a plan that starts before the gateway stops, with a record that is whole, cut in its last line and unreadable after the stop.
    Also a group that `userdel` left, a stub that fails and a second run that goes on, an installation without the lookup service, a missing scope file and record, and a record and scope file that cannot be read.
    Also the two files of the probe key, one of them alone, a folder in the place of one, and one that cannot be removed.
    `model statement` with a stub `systemctl` first on `PATH`: the stored statement for a missing settings file, for the planned unit and for a unit that was not read, an invalid settings file, a mistyped `--config`, a `systemctl` that is missing, fails or is killed, and the arguments that it gets.
*   `crates/cli/tests/support/script.rs` (Create): writes a script that a test starts.
    A child process writes it, so the test program never has the file open for writing, and Linux never refuses to start the script with "Text file busy".
    The tests of `crates/range-test` use it too.
*   `crates/cli/tests/support/terminal.py` (Create): starts a program on a pseudo-terminal, types at each prompt, and ends the program after 120 seconds.
*   `crates/cli/tests/support/skip.rs` (Create): says that a test cannot run on this machine, straight to standard error, so the line also shows when the test passes.
    When `CI` is set, the test fails, so CI never passes a test that did not run.
    The tests of `helper`, `gateway`, `fetch`, `data-tool` and `evidence` use it too.

#### 8. `packaging/`

*   Programs: `seawall` and `seawall-gatewayd`, built with `cargo build --release --locked`, go to `/usr/local/bin/` (root, 0755).
    `seawall-executord`, `seawall-lookupd` and `seawall-fetch` go there too.
    `seawall-helper` goes on the targets only.
*   `packaging/seawall-gatewayd.service` (Create): installed in `/etc/systemd/system/`.
    It runs the gateway as user `seawall-gw` and group `seawall-operators`, with `UMask=0027`.
    `StateDirectory=seawall/record` with mode 0750 makes the record folder `/var/lib/seawall/record`, owner `seawall-gw` and group `seawall-operators`, so the record files are 0640 and members of `seawall-operators` can run the evidence commands.
    A second line `StateDirectory=seawall/content` makes the content folder in the same way.
    A third line `StateDirectory=seawall/advisories` makes the folder of the gateway's own copy of the security data.
    `RuntimeDirectory=seawall` (0755) holds `/run/seawall/gateway.sock`.
    The gateway takes the installation identifier as a value, so `ExecStart=` reads `/etc/seawall/installation` in `/bin/sh` and fails on a missing or empty file, and `AssertPathExists=` names the missing file.
    The unit starts after `network-online.target`.
    It starts after the executor service, which its recovery calls, and also runs without it.
    It wants the lookup service and starts after it, and also runs without it.
    It restarts on failure and carries systemd hardening that keeps SSH and the Unix socket working.
*   `packaging/seawall-executord.service` (Create): runs the executor as user and group `seawall-exec`, with `UMask=0077`.
    Two units cannot share one `RuntimeDirectory=`, so its socket is `/run/seawall-executor/executor.sock`, in `RuntimeDirectory=seawall-executor` (0755).
    Its arguments are `--socket /run/seawall-executor/executor.sock`, `--write-key /var/lib/seawall/keys/exec/write`, `--scope /etc/seawall/scope.toml` and `--gateway-user seawall-gw`.
    docs/install.md installs and enables it, since the fix flow calls the executor.
*   `packaging/seawall-lookupd.service` (Create): runs the lookup service as user and group `seawall-lookup`, with its socket in `RuntimeDirectory=seawall-lookup` (0750).
    [domain_assessment.md](domain_assessment.md), "The lookup service", gives its keys.
*   `packaging/seawall-retest.service` and `packaging/seawall-retest.timer` (Create): the service is `Type=oneshot`, `User=seawall-retest`, `ExecStart=/usr/local/bin/seawall retest`, `TimeoutStartSec=infinity` (`seawall retest` bounds its own time by the number of targets), `After=seawall-gatewayd.service`, with the hardening of the gateway unit that applies to a client of a Unix socket.
    The timer is `OnCalendar=daily`, `RandomizedDelaySec=1h` and `Persistent=true`.
    "Re-test" gives what the run does.
*   `packaging/seawall-fetch.service` and `packaging/seawall-fetch.timer` (Create): the daily download of the security data as the user `seawall-feed`.
    [check_library_advisories.md](check_library_advisories.md), "Fetch and conversion", gives their keys.
*   `packaging/sysusers.conf` (Create): installed as `/etc/sysusers.d/seawall.conf` for `systemd-sysusers`.
    The three service users `seawall-gw`, `seawall-exec` and `seawall-retest`, each with a group of its own name, home `/var/lib/seawall`, shell `/usr/sbin/nologin` and no password, the two role groups `seawall-operators` and `seawall-approvers`, and `m seawall-retest seawall-operators`, so the gateway gives the re-test the operator role.
    A fourth service user, `seawall-lookup`, has the home `/`, and `m seawall-gw seawall-lookup` lets the gateway connect to the lookup socket.
    A fifth one, `seawall-feed`, has the home `/var/lib/seawall-feed`, and `m seawall-gw seawall-feed` lets the gateway read the security data.
    The gateway reads roles from the user database, not from the groups of the process.
*   `packaging/approvers` and `packaging/approvers-revoked` (Create): installed as `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` (root, 0644), with comments only.
    The approver keys of the tool's machine and the revoked keys, which the gateway reads at each `fix_approve` and before each `cancel` (`--approvers`, `--approvers-revoked`).
*   `packaging/config.toml` (Create): installed as `/etc/seawall/config.toml` (root, 0644): `guard_delay_seconds = 300`, `plan_expiry_seconds = 86400` (24 hours), `record_dir = "/var/lib/seawall/record"` and `record_file_bytes = 16777216` (16 MiB, the gateway's `RECORD_FILE_BYTES`).
    The gateway reads the check deadline and the table `[advisories]` at each `check` and `retest`, and the guard delay and the plan expiry at each `fix_plan` (`--config`), and allows and ignores the two record keys: it takes its record folder from `--record` and its file size from its constant.
    It also allows and checks the optional `check_deadline_seconds` (60 to 3600, default 900), the time of one target in a run of `check` or `retest` ([check_library.md](check_library.md), "Configuration file").
    The packaged file leaves it out.
    Its last table is `[advisories]`, with the default values.
*   `scripts/tests/test_packaging.sh` (Create): checks that the values of `config.toml`, the units, `sysusers.conf`, the gateway's `RECORD_FILE_BYTES` and the command line's default socket agree.
    It also checks that the retest service runs `/usr/local/bin/seawall retest` as `seawall-retest`, that `sysusers.conf` has the user and its `m` line for `seawall-operators`, that `TimeoutStartSec` is `infinity` and that `retest` follows its run within the bounds of `check`, and that the timer names the service.
    For the lookup unit, it checks each key of its sandbox, that `IPAddressDeny=` holds exactly the reserved blocks of [domain_assessment.md](domain_assessment.md), and that `sysusers.conf` has its user and the `m` line for `seawall-gw`.
    The gateway unit must want the lookup unit and start after it, and the gateway's default lookup socket must be the lookup unit's socket.
    For the unit of the download, it checks each key, that the timer names it, its user with the `m` line for `seawall-gw`, and that the units, `config.toml` and the uninstall name the same folders.
    The unit's second `StateDirectory=`, its `--content`, the gateway's default and the constant of the uninstall must name one content folder.
*   `scripts/tests/test_helper_units.sh` (Create): checks the directives of `helper/seawall-firewall.service` and of both drop-ins of `nftables.service`, runs the shell lines of both drop-ins with stubs, refuses a start order that can make a cycle, and checks that `range/provision.sh`, `helper/install.md`, `docs/install.md` and the uninstall commands of the command line name the same install paths.
*   `docs/install.md` (Create): the install steps on the tool's machine and the layout: programs, `/etc/seawall/` for configuration, the installation identifier and the scope file `scope.toml` (root, 0644), `/var/lib/seawall/record/`, `/var/lib/seawall/content/`, `/var/lib/seawall/keys/gw/` and `/var/lib/seawall/keys/exec/`, and the runtime folders `/run/seawall/`, `/run/seawall-executor/` and `/run/seawall-lookup/`.

#### 9. `range/`

*   `range/up.sh` and `range/down.sh` (Create): start and stop the range machines.
    `up.sh --machine <name>` starts one of them.
*   `range/provision.sh` (Create): provisions a range machine from inside, at its first boot.
*   `range/package-lists.sh` (Create): gets the apt package lists of a release at the dated snapshot, once for all its machines.
*   `range/machines.toml` (Create): four machines, two per distribution: one with all planted weaknesses, one with none.
    Each planted machine has a loopback `address` of its own ("Test range").
    Today the file has twelve machines in three roles, as "Test range" says.
*   `range/scope.toml` (Create): the test scope file.
*   `range/README.md` (Create): what is planted where.
*   `range/test-inspect.sh` (Create): the check range test.
    It checks, on a running range, `finding` and `clean` for each check, `check_failed` for a failing helper command, the refusal of a wrong host key and of a wrong helper checksum, and `scripts/verify_chain.py` on an export of the record.
    Replaced since by the check cases of `seawall-range-test` (`crates/range-test`).
*   `range/test-fixes.sh` (Create): the fix range test.
    It checks, on a running range and for each reversible check, that the fix closes the finding, the reverse restores the fact, and a failed health check reverses the step.
    The two reachability-affecting steps, applied with a guard delay and never confirmed, are reversed by the target itself.
    The helper refuses each case of the refused-input list that SSH can carry.
    It ends with `scripts/verify_chain.py` on an export of the record, and copies the export to a folder that the `integration` workflow uploads.
    Replaced since by the fix cases of `seawall-range-test` (`crates/range-test`).

#### 10. `docs/`

*   `docs/threat-model.md` (Create).
*   `docs/dependencies.md` (Create).
*   `docs/agents.md` (Create): how an agent runs Seawall for a person.
    Every command of `seawall` with its arguments, output and exit codes, the gateway socket protocol with its fields and refusal reasons, what an agent leaves to a person, and how it checks its own work with the record and `scripts/verify_chain.py`.
    It covers the code on `main` and grows with each feature.
*   `docs/page.md` (Create): the guide for the person who opens the page, with the SSH tunnel and what protects the page on Linux, on macOS and through a tunnel.
*   `docs/runs/fixes/` (Create): the record of one CI run of the fix range test, accepted by `scripts/verify_chain.py`, with a README that names the run and its commits.
*   `docs/runs/signed-plans/` (Create): the record of one CI run of the fix range test with signed approvals, accepted by `scripts/verify_chain.py`, with a README that names the run and gives the reason that each refused plan of the `signed-plans` case returned.

#### 11. `crates/web/`

The page: the small server behind `seawall web`, and the data for it.
The server shows who the person is, the role, and each server of the scope file with its state and its lane.
It also shows one server, one problem or one fix with the line of the record behind each fact, the list of the fixes, and the lines of the record itself.
The data is a library that reads the record itself, checks every line and folds the lines into states.
`Source` has no thread, socket or timer of its own that outlives a call: its caller calls `Source::advance` again and again, with a pause of 500 ms when there is nothing to do.

*   `crates/web/Cargo.toml` and `crates/web/README.md` (Create): the crate definition, and the files, the use and the tests of the crate.
*   `crates/web/src/lib.rs` (Create): the public items.
*   `crates/web/build.rs`, `crates/web/src/page_list.rs` and `crates/web/src/page.rs` (Create): the page as a fixed list of files in the program.
    The build script takes the files that `web/dist/SHA256SUMS` lists, and ends the build when a name or a SHA-256 does not fit.
    Without that list, everything still builds, and the program has no page.
    `cargo run --locked -p xtask -- web-build` writes `web/dist/`.
    No path of a request ever becomes the name of a file.
*   `crates/web/src/server.rs` and `crates/web/src/request.rs` (Create): the server.
    *   The address.
        It binds 127.0.0.1 and a random port from 32768 to 65535, and tries another number when one is in use, at most 100 times.
        A program that had a port before can leave a service worker in the browser, so nobody can choose the port or guess the next one.
    *   The checks.
        Each connection and each request passes these checks in this order, before any route: the user of the connection, one of 16 places, the form of the head, `Host`, `Origin`, `Sec-Fetch-Site`, and for every path under `/api/` a valid key, or for `POST /api/session` a valid code.
        A failed one gives a bare 403, a missing place a 503, and a wrong form a 400, 413 or 431.
        One list holds all routes, and the test of the checks is made from it.
    *   The form.
        One request for each connection, HTTP/1.1 only, no chunked body, a head of at most 16 KiB and 64 fields, and a body of at most 4 KiB.
        A whole request has 10 seconds, and so has a whole answer.
        Four threads accept connections, and a connection without a place gets one write from such a thread, which never waits for a client.
        On Linux, up to 4096 connections wait for these threads, and not the 128 of the standard library.
        When that queue is full, the system drops new connections, those of the person too, and the person's system tries again only after longer and longer pauses.
        The four threads, and the look at a closed connection in `caller.rs`, empty the queue faster than one process of another user fills it.
        Several such processes together can still fill it, and the page then loads some seconds late.
        A longer queue only delays the drops.
    *   The routes.
        The files of the page, `POST /api/session`, `GET /api/state`, `GET /api/server/<name>`, `GET /api/fix/<plan id>`, `GET /api/record`, `POST /api/record/check` and `POST /api/end`.
        There is none for approve, undo, decline, stop or resume.
        `GET /api/state` gives the whole list, and `GET /api/state?since=<version>` waits up to 25 seconds and gives the servers that changed.
        `GET /api/server/<name>` gives one server, and `?check=<id>` adds one check on it.
        The name must be in the scope file, and the check in the library or in the record, or the answer is a 404.
        `GET /api/fix/<plan id>` gives one fix, or a 404 when the record does not have the plan.
        `GET /api/record` gives the newest 100 lines of the record, and `?before=<seq>` the 100 lines before that one.
        `POST /api/record/check` reads the whole record again, and changes nothing in it.
        No other route and no other query exists.
        At most 4 requests wait at a time, so they leave 12 of the 16 places, and one more gets a 503.
        A request that has news already needs no place to wait.
        The program does not see that a browser is gone before it writes the answer, so a place can stay taken for 25 seconds.
    *   The headers.
        Each answer has a content policy that allows the page only its own files and its own server.
        There is no cookie, because a cookie belongs to an address and not to a port, so the browser also sends it to the programs of other users.
*   `crates/web/src/session.rs` (Create): the code and the session.
    The code has 128 random bits and works once, for 2 minutes.
    It gives a key of 256 random bits.
    The program keeps only the SHA-256 of both.
    There is one session, and it ends 8 hours after the last action of the person, 12 hours after its start, with `/api/end`, with a new code and with the program.
    A request that waits for news, or asks about one server, one fix or the lines of the record, is no action, so an open tab does not make the session longer.
    A new check of the record is one, because only a person asks for it.
    The end of the session wakes the waiting requests, and they get a 403.
    A second use of a code ends the session and tells the terminal, also when the session has ended before.
    The clock also runs while the machine sleeps.
*   `crates/web/src/caller.rs` (Create): the user check.
    On Linux, the program first looks with one `poll` whether the client has closed its end, and refuses such a connection.
    That look costs much less than the question to the kernel, and it can only refuse, because the question refuses a closed connection too.
    Then the program asks the kernel for the client's end of the one connection, over `NETLINK_SOCK_DIAG`, by its exact addresses and ports.
    It does not read `/proc/net/tcp`: the kernel walks its whole table for each read.
    With such a read for each connection, one process of another user that opens and closes connections without a pause stops the page, unless the closed ones are refused before it.
    Before Linux 6.9, one lock of the whole machine (`sock_diag_mutex`) guards the question, and any user can hold it for many seconds with one call.
    The page then waits until that program ends, and nobody gets in.
    This is a known limit: Debian 13 has Linux 6.12, and Ubuntu 24.04 has 6.8 with a newer kernel to install.
    A question from another thread waits for the same lock.
    One read of `/proc/net/tcp` for many connections needs no lock, but one process that connects without a pause still stopped the page in a trial that did not refuse closed connections first.
    Only an established connection of the own user passes, because the kernel gives user 0 for a closed one.
    No entry and every error mean no.
    At the start, the program asks for a connection to itself, and does not start when the kernel gives no answer or another user.
    macOS has no such check, and through an SSH tunnel every connection belongs to the person's login.
    The code and the key protect there.
*   `crates/web/src/source.rs` (Create): `Source`, which reads and follows the record.
    *   The first load.
        It reads the newest files first, as many side by side as the machine has cores, from 2 to 8.
        When a file starts more than 30 days before now, the first view opens and says that it is not whole.
        The older files follow, with a look for new lines between two reads, and at the end a fold of all lines replaces the first one.
        The time in a line only picks where the first view opens, and never what is checked.
    *   Trouble.
        `Source::view` gives the states or one of four troubles, and no state beside a trouble.
        `Reading` is the first read, or a read of the whole record after something in it changed.
        `Broken` names the file, the line and the reason.
        `Lost` means that the last known line is not in the record ("Following the record").
        Both stay until the caller asks for a new check with `check_again`.
        `check_again` keeps the note of a line that was taken back, so no request to the page can remove it.
        During a read of everything it changes nothing, so many requests cannot keep that read from its end.
        It keeps the last known line, so another record in the same folder stays `Lost`.
        To accept that record, such as a new one after a damaged folder was moved aside, the caller makes a new `Source`.
        Only a person decides that, because the new source knows no earlier line and cannot see a loss from before.
        `Unreadable` is an I/O error.
        It loses no work: the next call does the same step again, and the first one that works shows the same view as before.
        After the error, the source lists the folder.
        When a file that it knows is missing, no new try can read it, so the source begins again and then gives `Broken`, `Lost` or the states.
        A folder that cannot be listed is an error to wait for.
        Another record with as many files can also be in the folder after the error.
        So during the first load, the source looks for changes before it does the step again.
        When something that was checked changed, it begins again and compares no line of the new record with an old one.
        New lines of the gateway are added, and no work is lost.
    *   The lines before a break.
        After `Broken`, the next calls read the record up to its first break, and the trouble then names that one.
        `Source::before` says how this read ended: some lines fit, none fits, or nobody knows, because no break was found, or a file changed or went away meanwhile.
        `Source::record_lines` gives the lines that fit, and `Source::view` still gives no state.
        From then on, only `check_again` ends the trouble.
        An I/O error or a folder that was moved away removes only the lines, because a person who follows the steps for a broken record moves that folder.
    *   Values.
        Of what was read on a server, the fold holds only the keys of the items and the left-out folders of a scan.
        `Source::lines` reads the lines of a part again and checks that they are the lines that the states come from.
        A line that does not match hides every state, and the source begins again.
        An I/O error gives `Unreadable` to the caller and changes nothing, because the states come from lines that were checked.
        `Source::advance` reports only what it meets itself, and it does not read older files while it follows the record.
        So an older file that cannot be read gives the error at each call of `Source::lines`, while the view stays open.
*   `crates/web/src/fold.rs` (Create): `Fold`, the states of servers, their lanes and the runs.
    *   Two answers for a server.
        `Fold::report` is the answer of the operation `report` when the view is whole.
        `Fold::server` puts newer lines of `retest` over it: the line of a re-test of the same machine gives the state of its own check when its `seq` is higher than that of the check's line in the current run.
    *   The word for a server.
        It is that of the worst line that does not count as accepted: Problem, Check failed, Not checked, Clean, in this order.
        A check that did not run because of its requirement stays Not checked until the check itself has a newer line, also when a re-test makes the requirement clean.
        A clean server whose last complete run is more than 36 hours old is Not checked.
        The time of that run comes with it only when the run itself was clean, and not when only a later re-test made the server clean.
        A run whose time is more than 5 minutes after now, or cannot be read, also counts as old.
        Its time names no day on which the server was clean, so it does not come with the word.
        5 minutes is the difference that the gateway also allows between its clock and the one of a target ("Unfinished actions").
        An old problem keeps its word and is marked as old, because hiding a known problem is worse than an old date.
        While the older files are not read, a server with no complete run so far has the answer "not read yet" and no word.
    *   Lanes.
        For each server and check, a lane is a list of spans: a state, a reason, and the first and the last line that said so.
        A span also names its lines of re-tests, because a moment does not say which check a re-test looked at.
        Nothing fills the time between two spans.
        A gate line, a target line, or a complete run of `check` without a line of the check ends its span.
        A gate line or a target line is also listed as a try.
        The lines are put in the order of `seq`, also when a re-test went beside a run of `check`.
        The first complete run of a profile makes the lanes of a server, and they begin with the earlier lines of re-tests of the same machine.
    *   Contacts.
        For each server name, the fold keeps which lines of the gateway show a contact with the server, from the moment that it reads the line.
        So a line of a run that never ended counts, and so does a line of `scope_check` or `fix_plan`.
        "No answer" ends at every line about the server that does not have `no_answer`.
        Another reason of a failed gate ends only at a read, or at a gate line with another result.
        A line of `scope_check` or `fix_plan` with `read_key_invalid` does not end it, because the gateway made no connection.
    *   Runs.
        The phase "started" says only that the record holds no end line.
        A gateway that was killed, or whose record write failed, leaves such a run until a later run of the same action starts.
        Whether the run still goes is a question to the gateway (`status`).
    *   Moments.
        For each server, a moment is one complete run of `check` or one run of `retest`, with the word of the whole server at that time.
        It also holds the time of the complete run that the word rests on, which a re-test does not move.
        The word comes from the same rule as the current one, so a lane and its row never disagree.
*   `crates/web/src/lane.rs` (Create): the lane of a server or of one check, from its moments and its plans.
    *   Known time.
        The time between two moments counts as known when both have the same word.
        For Clean, the later moment must also come at most 36 hours after the complete run under the earlier one.
        Otherwise a server that nobody checked for a week looks clean for that week.
    *   After the last moment.
        A bar or a line goes on to now, marked as not checked since.
        A clean lane ends 36 hours after its complete run, and from there the time is not known.
    *   Fixes.
        A fix counts as kept only after an `outcome` line of `apply` with `applied`, and as undone only after one of `reverse` with `reversed`.
        It never changes the word of the last check, because only a check knows the state.
        The first line of a reverse ends the kept fix.
        When a kept fix of another check leaves, the high line ends too, and no fix makes a new one before the next check, because nobody knows then whether the server is clean.
        When that reverse failed, the row also loses its text about the other fix, because nobody knows then what is still wrong.
        A plan names the server and not its machine, so a line from before the first check of the present machine makes no mark.
        A fix that was kept before that check still counts as kept, so a later reverse of it ends the high line like any other.
        A line of a plan for an old machine that comes after that check still counts, which is a known limit.
*   `crates/web/src/list.rs` (Create): the answer about the servers, as a pure function of the view, the scope file, the library, the gateway and the time.
    A trouble gives the names of the servers and no word, moment, mark, count or time.
    A server whose lines are not read yet has only its name.
    For a failed check, `since` is the start of its reason, and the answer about one server takes it from the same function.
    `no_answer_since` has that time only while the newest line about the server is a no-answer.
    `looked` is the time of the newest moment, also of a re-test.
    A clean server is Not checked in the list when the reverse of a kept fix began after its last check, also when it ended with `reversed`.
    The answer about one server keeps the word of the last check, with the reverse beside it.
    Both name the same reverse: one that did not end comes before one that ended with `reversed`.
    The problems of a server come in the order of exposure of `report`, and then of the check id.
    A lane goes back 30 days, with at most one check an hour, or one in 5 minutes in the last day.
    Each row and each problem names the line of its state.
*   `crates/web/src/detail.rs` (Create): the answer about one server and one check on it, as a pure function of the same input.
    *   The line of a fact.
        Each fact names its line of the record, or says that it comes from the scope file, from the library or from no line.
    *   Not known.
        A check that failed or was not done has its own list, and no count of clean includes it.
        A check is clean only by a line that is at most 36 hours old.
        A later line for the whole server, or a kept fix of the check that left after that line, makes it not known.
        The age is that of the line that gives the state, also when it is a line of a re-test.
        In every other case the answer says why nobody knows the state.
        The same rule decides about the server of the address and about each other server.
        So "no other server has this problem" is never said about a server that nobody knows.
    *   What happened.
        Looks in a row that said the same are one part, by the rule of the lanes.
        The first line of the reverse of a kept fix ends a clean part, and only a line with `reversed` says that the fix is undone.
    *   Values.
        The fold holds no value beside the keys of the items and the left-out folders, so the answer names the lines to read again, and the thread that owns the `Source` reads them.
        A value counts only when its `read` line is of the same run and the same server.
        A line without `reads`, such as one of a re-test, gives the values of its own `results`.
        An answer has at most 20 values, each with at most 40 lines and 2,000 characters.
*   `crates/web/src/fixes.rs` (Create): the fixes of the list and the answer about one fix, as pure functions of the same input.
    The record decides the state, and the gateway only confirms that a plan waits, that a fix runs, or that it still holds a kept fix.
    A fix whose end is not in the record is never shown as kept or undone, also when the gateway knows the end.
    The answer then says only what a person can still do.
    The list always has each fix that waits, runs or has no known end, and the newest 100 others.
    The fold holds no person, no result of a health check and no reason, so the answer names the lines to read again.
*   `crates/web/src/record.rs` (Create): the answer with 100 lines of the record, their fingerprints, and whether the record is whole.
    While older lines are unread, the checked lines have a hole, so the answer goes back only to the first line of the newest part.
    With a trouble, no line has a state or a mark, because both say something about a server.
    Its sentence gives the id of a check in place of the title, because a title says how a server is.
*   `crates/web/src/sentence.rs` (Create): one sentence for each line of the record.
    The page gets this text and never the fields of a line.
    A new kind does not compile without a sentence, and a kind that this version does not know says so.
    A person stands only at a line that is their act, and never at a result.
    A refused import at the start of a check names nobody, because the caller asked for the check and not for the import.
    For a broken record, a sentence does not say how a fix ended or whether a value was read.
    Only a line that names a check has a state.
    The branch of a fix comes from the effect of its line in `plans.rs`, so only a line that says `applied` gives a tick.
*   `crates/web/src/advice.rs` (Create): splits the advice of the library into lines and loses no word.
    Numbers stand only where the text itself gives an order and no choice, because a number before "Otherwise" makes a choice look like the next step.
*   `crates/web/src/text.rs` (Create): one function that every text of a server, a reason or an error goes through.
    It writes a control character, or one that changes the direction of text, as its number, and cuts at 200 characters.
    A second function splits a value into lines first, with the limits of `detail.rs`.
*   `crates/web/src/follow.rs` (Create): one thread that owns the `Source`, one that asks the gateway, and the list that both make.
    A request for the list reads only the finished list, so it never waits for the disk or the gateway.
    A request about one server, one fix or the lines of the record, or for a new check, puts a question into a channel with 8 places and waits at most 5 seconds.
    A question about the record needs no scope file, so a wrong scope file does not hide the lines.
    The first thread answers at most one question between two looks at the record, so questions never stop the following of the record.
    The list is made again at most 4 times a second when a line comes, and once a minute because a clean server gets old without a line.
    The scope file is read every 5 seconds.
    Each server keeps the version of its last change, and a version holds a random part of the start of the program, so a page from an earlier start gets the whole list.
    When the first thread has not looked for 30 seconds, the answer is a trouble and no state.
*   `crates/web/src/gateway.rs` (Create): the three questions to the gateway.
    Every 5 seconds the program connects without blocking, asks about the plans and closes the connection.
    After two failures in a row, the page says that Seawall does not answer, with the time of the last success.
    A gateway that takes connections and never answers is not seen.
    When the record has a run without an end line, and the user has a role, the program asks `status` for that run.
    Only the state `running` shows a check that goes on, and another answer is kept, so an ended run is asked once.
    An ended run costs the gateway a read of the whole record, which can take longer than the 2 seconds that one look waits.
    The question then stays open, and a later look reads its answer, so the program never has two questions open.
    A question that is lost, because the connection closed or no answer came after 120 looks, is asked again after about a minute, and then after twice as long each time, up to an hour.
    On the first connection of each look, it sends `plan_show` for the plans that wait or started, and for the kept fixes that a page has open.
    It goes on with a kept fix while the gateway names an undo that the record does not have.
    One look asks about at most 100 plans and takes at most 2 seconds for all of them.
    The plans that started come first, then those that a page has open, and a plan that was not asked about has no answer.
    The gateway and the record do not change at the same moment.
    So three answers need a second look that says the same: that the gateway does not have the plan, that a started fix has an end, and that a kept fix has an undo.
    After two looks without an answer, nothing is known about the plan.
    Without a role it asks neither question, because the gateway writes a line for that refusal.
*   `crates/web/src/plans.rs` (Create): the plans, with one state from the last line that sets one.
    A plan starts with its `check` line of `fix_plan`, or with its apply intent when that line is missing.
    An outcome with a state that the fold does not know for its action is unknown.
    A `decline` line sets the state "declined".
    A refusal is a line of its plan and leaves the state as it is, with two exceptions: `stopped` of `fix_plan` means that the gateway kept no plan, and `plan_expired` of `fix_approve` or `fix_decline` that it removed a waiting plan.
    "Planned" says only that the plan was made.
    Whether it still waits is a question to the gateway (`plan_show`), because a gateway that starts again forgets a waiting plan and writes no line.
    "Approved" says only that the approval was written.
    What became of the plan is the same question, because a plan whose `intent` line cannot be written waits again.
    "Failed" says that the apply failed, or that the gateway found later, at a start or by a `fix_settle`, that the fix is not applied.
    In that second case, the fix never ran or the timer undid it, so the server can have had the fix for a time.
*   `crates/web/tests/source_tests.rs` and `crates/web/tests/fold_tests.rs` (Create): a record that changes while the source follows it, the first load, and the tables of states, lanes and plans.
*   `crates/web/src/server_tests.rs` and `crates/web/tests/page/` (Create): the tests of the server on a real socket, and the small page that they serve.
*   `crates/web/src/list_tests.rs` (Create): the tests from record lines to the answer about the servers.
    They also write the saved answers in `web/test/answers/` and compare them, so the tests of the page begin at the record.
*   `crates/web/src/detail_tests.rs` (Create): each case of a check on a server, and a walk over a whole answer that looks up the line of each fact in the record.
*   `crates/web/src/fixes_tests.rs` (Create): each state of a fix with each answer of the gateway, and the saved answers about the fixes.
*   `crates/web/tests/by_hand.rs` (Create): the time to check 1 GB, and the comparison with `report` on a record of the test range.

The first states of a record of 1 GB must be there within 10 seconds on a machine with 8 cores.
On 2026-12-24, a record of 1.03 GB (1,674,456 lines in 62 files, 28 days of one check a day of 200 servers) took 5.6 seconds and 4.4 seconds in two runs, with 1.3 GB of memory at the peak.
The machine had 11 cores and was busy with other work, with a load of about 17 in the first run and 11 in the second, so these are no times of a quiet machine.
The measurement on a quiet machine is still open.
All lines were from the last 30 days, so the first view and the whole record came at the same time.
On 2026-12-25, with a record of the same size on a machine of the same kind, the answer about one server took 3 ms, and the one with a check on it at most 18 ms.
The longest answer while the record was loaded took 0.8 seconds.
When a quiet machine with 8 cores misses the limit, a saved point to start from becomes a task of its own.

### Verification Plan

*   **Build**: no step of its own.
    `cargo clippy --workspace --all-targets --locked` and `cargo test --workspace --locked` in `scripts/check.sh` build the code.
    `xtask check-plan` selects which of the tests run for a change (AGENTS.md, "Build and test").
*   **Unit tests**: `cargo test --workspace`.
*   **Lint**: `cargo fmt --check`.
    `cargo clippy --workspace --all-targets -- -D warnings`.
    `cargo deny check`.
*   **Helper**: the tests of `crates/helper` run every case of the refused-input list with its exact words on the build machine, in the `test` step of `scripts/check.sh`, from the list in `crates/helper/tests/common/`.
    That includes the cases that SSH cannot carry: no words, an empty word and a blank inside a word.
    The `helper-build` step of `scripts/check.sh` builds both binaries and writes `helper/SHA256SUMS`.
    The job `helper-sums` of `ci.yml` checks the Linux build, and `helper-compare` compares it with the macOS build when there is one.
    `release.yml` publishes only when both builds equal `helper/SHA256SUMS.release`.
*   **Page**: the step `web` of `scripts/check.sh` runs `cargo run --locked -p xtask -- web-build --check`.
    It refuses a forbidden word, a type mistake and a file above its size limit, and compares two builds in two folders.
    The tests in `web/test/` plant each of these faults.
    They also run the session, the list and the answer about one server against a stand-in for the server, and draw lanes from the saved answers.
    One test opens the built page in the installed Google Chrome, under the content policy of the real server.
    It fails when a text of a server becomes markup, a link or a request, when the policy refuses something, when 200 servers need more than 4,000 elements, when a change of one server draws another row, or when a broken record leaves a state on the page.
    It also walks through the list with keys only, and fails when a key does the wrong thing, when the focus is lost, or when one step of the selection changes more than 4 elements.
    It opens the screens of one server, of one problem, of the fixes and of the record too.
    It fails when a screen of a fix shows a command that approves, or when an old state stays on the page after another program took the port.
    The step prints the SHA-256 of each file, so a person can compare a CI run on Linux with a build on macOS.
    Without Node.js or Chrome, `scripts/check.sh` fails before its first step.
*   **Page server**: the tests of `crates/web` send each route a request with each wrong `Host`, `Origin`, `Sec-Fetch-Site`, code and key.
    They also send requests that are too long, too slow or in another form, and hold all places.
    On Linux, a second real user connects through `sudo`, also without a pause, and with `CI=true` the test fails when that is not possible.
    A person tries the browsers and the SSH tunnel by hand.
*   **Range tests**: scripted runs against `range/`, which need a machine with hardware virtualisation: in CI a GitHub-hosted Linux runner, and otherwise the SSH range on the owner's first node, as "Test range" says.
    On the range, the helper's six modes work on each distribution.
    *   The check cases of the range test `seawall-range-test` (`crates/range-test`) check that each check that the base machines plant reports `finding` for its planted weakness and `clean` on a machine without it.
        The range cannot plant `ssh-pubkey-auth`, because the tool signs in with a key, nor `service-ssh-active`, because it signs in through that service, so both checks are `clean` on every planted machine.
        It does not plant `logging-journald-active` either, because a stopped journal hides the logs of the range.
        The checks that only a variant plants are `clean` on the base planted machines.
        A helper command that fails is reported as `check_failed`.
        A target with a wrong host key or a wrong helper checksum is refused.
        The case `full-check` also runs `seawall check` in its text form, and checks that it prints the `corr` first and exits with the exit code of the run.
        The case `verify-chain` runs `scripts/verify_chain.py` on an export of each record.
    *   The fix cases of the range test check, for each of the three reversible checks whose step the helper performs, that the fix closes the finding, that the reverse restores the fact to its prior value, and that a failed health check triggers the reverse.
        For each of the three steps, applied with a guard delay and never confirmed, the target reverses the step by itself when the tool is disconnected.
        The case `refused-forced` sends each refused case of the list through the forced commands of every planted machine, and each is refused.
        On the other machines, it sends only the first case for each account.
        In the daily run and before a release, every machine gets the whole list.
        `verify-chain` copies the checked export of the fix cases' record to a folder that the `integration` workflow uploads.
        The record of one CI run is in `docs/runs/fixes/`.
        The record of a CI run with signed approvals, and the reasons that the refused plans of the `signed-plans` range case returned in that run, are in `docs/runs/signed-plans/`.
    *   `scripts/verify_chain.py` accepts the exported record of each run and rejects a copy with one edited line.
*   **Model checks**: the step `specs` of `scripts/check.sh` runs `everystate test specs/suite.json`.
    It checks the TLA+ models of [specs/](../../specs/README.md) in every order and at every failure point of a small model: the fix flow on a target (no half-applied step, every applied step confirmed or reversed or held busy, also when a signed apply reaches the helper twice or after its plan failed, a reverse restores the fact, one apply at a time, nothing acts after uninstall, a `fix_settle` beside a late copy, a restart and a second plan), the approver-signed plans (only a valid, unexpired, unused block applies, and the gateway sends no block of a revoked key) and the record (every applied step has its approval and intent lines before it, and no plan is settled twice).
    A seeded config for each invariant shows that the invariant catches the bug it names.
*   **Trace conformance**: after the range tests, `scripts/check-integration.sh` converts the record of the fix cases of the range test with `seawall-record-trace` and checks each plan against `specs/Record.tla` and `specs/FixFlow.tla` with `everystate conform` (step label `conform`).
    The `signed-plans` range case sends its plans to the helper directly as `seawall-write`, not through the gateway, so it writes no record line.
    With `--out`, it writes one line per helper call to `signed-plans.jsonl`, which the step converts into one trace and checks against `specs/SignedPlans.tla`.
    `scripts/tests/test_record_conform.sh` checks that a record with a line out of order fails, and `scripts/tests/test_signed_plans_conform.sh` that a copy of the helper calls in which an unsigned, expired or replayed plan applied fails.
*   **Journeys**: CUJ 1 to CUJ 6 as scripted runs on the range.
