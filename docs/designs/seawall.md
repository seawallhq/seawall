# Server exposure checker with reversible fixes

*   **Author:** Filipe Oliveira
*   **Status:** In Review
*   **Date:** 2026-12-17

--------------------------------------------------------------------------------

## Overview

This document designs Seawall as a whole. The other documents in `docs/designs/` describe its parts in depth, and each marks what is not built yet.

Seawall is a self-hosted tool for an organisation that has no security team but has a person who administers its Linux servers. It checks those servers from the inside for a small set of weaknesses that automated attackers use, applies a reversible fix after a person approves it, reverses the fix if a health check fails, re-tests on a timer, and writes every action to a record that can be verified without the tool.

Seawall calls no model and runs no attack agent today. [models_local_operation.md](models_local_operation.md) specs model drafting of check files, which is not built yet.

## Vocabulary

*   **Operator:** the person who installs and runs the tool. An operator can view and plan.
*   **Approver:** a person allowed to approve a fix. The operator can also be an approver.
*   **Target:** a server named in the scope file.
*   **Scope file:** the list of targets the tool is allowed to touch.
*   **Helper:** a static binary the operator installs on each target. It is the only thing the tool's accounts are allowed to run there.
*   **Check file:** one file that pairs a way to detect a weakness with its fix, the reverse of that fix, and a health check.
*   **Step type:** one of the closed list of actions the helper can perform.
*   **Finding:** the result of running a check against a target.
*   **Plan:** the steps proposed to fix one finding on one target.
*   **Fix card:** the description of a plan shown to the approver.
*   **Plan block:** nine lines, the version line `seawall-plan 1` and the eight lines that name one plan's target, its host key, the plan id, the step, its words, the guard delay, an expiry and a one-time nonce. The approver signs the block, and the helper checks the signature.
*   **Approver key:** an approver's own Ed25519 key, a file with a passphrase or a hardware key, that signs plan blocks. Each target lists the approver keys it accepts.
*   **Saved state:** what the helper stores on the target before a step, so the step can be reversed.
*   **Lock-out guard:** the helper's scheduled automatic reverse for a step that can cut the tool's access.
*   **Record:** the append-only log of everything the tool intended and did.
*   **Fingerprint:** the SHA-256 value that links one record line to the next. Used for nothing else in this document.
*   **Range:** virtual machines with planted weaknesses, used to test the tool. They are targets of a test installation.

## The Problem

In 2026, open AI attack frameworks appeared in real intrusions. Google's threat intelligence group documented one, ARTEX, in use by extortion and espionage operators from August 2026 ([Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)). Reporting on another, Cairn, says such campaigns mostly succeed through weak credentials, authentication bypasses and old known flaws ([Help Net Security](https://www.helpnetsecurity.com/2026/11/23/cairn-ai-agents-autonomous-attacks/)). The author has not checked these sources against primary reports.

For an organisation without a security team this leaves three gaps:

1.  **Weaknesses are reported faster than they are fixed.** Of about 530 serious open-source bugs Anthropic had disclosed by 2026-05-22, 75 were patched ([Anthropic](https://www.anthropic.com/research/glasswing-initial-update)). That figure is about open-source maintainers. The author assumes, without evidence, that small organisations are no faster.
2.  **Nobody is on watch when an attacker arrives.**
3.  **A report of "no problems" cannot be told apart from a check that did not run.** One vendor lists this among the failures of AI triage tools ([D3 Security](https://d3security.com/blog/ai-soc-when-its-wrong/)).

Seawall addresses gaps 1 and 3 for four kinds of weakness. It does not address gap 2.
## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| G1 Check | The tool reports four kinds of weakness on each target. | Check files run through the helper's read-only mode. | Checks are made from inside the target. The tool does not test what is reachable from the internet. |
| G2 Fix and verify | A reversible fix is applied after approval, health-checked, reversed on failure, and re-tested on a timer. | Plans built from step types. The helper saves state and applies. | Package upgrades are reported, not applied. A health check sees only what it tests. |
| G3 Record | Every intended action is written before it starts, and every result is one of a fixed set of states. | Append-only record with chained fingerprints. | Edits are detectable only against a fingerprint the operator stored off the machine. |
| G4 Containment of the tool | A compromise of the tool's machine cannot run arbitrary commands on targets. | The tool's accounts on a target are allowed to run only the helper, which checks every parameter. | The attacker applies only plans that an approver signed, and can still deny service by reversing signed changes or holding them back. An approver who signs on the tool's machine lets the attacker get its own plans signed. With a key file, the attacker also gets the key. A flaw in the helper removes this limit. |
| G5 Tested on the real path | Every range test runs through the same components a real target uses. | Range machines are targets of a test installation. | The range is built by the author. |

**Design size:** one operator, up to 20 targets per installation.

## Non-Goals

*   No model call or attack agent today. Model drafting of check files is in [models_local_operation.md](models_local_operation.md) and is not built yet.
*   No testing from outside the organisation's network.
*   No login attempts with guessed or default passwords against a target.
*   No fix applied without approval.
*   No package upgrade applied by the tool.
*   No copies of real servers.
*   No web interface.
*   No managed service, console or hosting by the author.
*   No action on a target that is not in the scope file with a matching host key.

## What the tool claims

A closed finding means: a check that failed on this target now passes, at this time, with these recorded inputs. It does not mean the target is secure.

## Open Questions

*   **Q2. Decisions accepted in bulk.** The entries marked "review" in the decisions table were proposed during two review rounds and accepted by the author without individual discussion. Round 2 found faults in several round 1 proposals, which were then removed. The author can reopen any of the remaining ones.
*   **Q3. Sources.** Two sources cited under Alternatives were reported by an independent reviewer and have not been opened by the author.

## Critical User Journeys (CUJs)

### CUJ 1: Install and first check

*   **Given**: An operator with one Linux machine for the tool. On each of three servers the operator has administrator access.
*   **When**: The operator runs `seawall init`. Follows `docs/install.md` on the tool's machine and `helper/install.md` on each server to create the two accounts and install the helper and its permission rule. Writes the scope file. Runs `seawall scope check` and then `seawall check`.
*   **Then**: The tool confirms each server's pinned host key and that the installed helper matches the expected checksum. It runs every check file through the helper's read-only mode and prints each finding with its state. Nothing on the targets has changed. Every step is in the record.

### CUJ 2: Approve and apply a reversible fix

*   **Given**: A finding from a check file of class reversible.
*   **When**: The operator runs `seawall fix plan <finding>` and an approver runs `seawall fix approve <plan>`, which signs the plan's block with the approver's key ([check_library.md](check_library.md), "Approver-signed plans"). The command line takes the finding as its target, its check id and its argument: `seawall fix plan <target> <check> [<argument>]`.
*   **Then**: The plan command prints the fix card: what changes, what can break, how it is reversed, and what the health check does and does not test. After approval the helper saves the prior state on the target and applies the step. The tool runs the health check and the check again and records the outcome. If the health check fails, the tool has the helper reverse the step.

### CUJ 3: A fix that can cut the tool's access

*   **Given**: A plan whose step is marked reachability-affecting.
*   **When**: The plan is applied.
*   **Then**: The helper schedules its own reverse on the target before applying. The tool reconnects, runs the health check, and tells the helper to cancel the scheduled reverse. If the tool cannot reconnect within the delay stated in the plan, the target reverses the step without the tool. The record then holds an intent with outcome unknown until the tool next reaches the target and reads the helper's state.

### CUJ 4: A human-only finding

*   **Given**: A finding from the package check.
*   **When**: The operator runs `seawall fix plan <finding>`, with the finding given as its target, its check id and its argument.
*   **Then**: The tool prints the package, the installed version and the version that fixes it, and states that a person must upgrade it. No plan is created. The re-test timer reports the finding as closed once the version changes.

### CUJ 5: A weakness returns

*   **Given**: A closed finding.
*   **When**: The re-test timer runs and the check fails again.
*   **Then**: The result is written to the record and the timer's unit ends with an error, which appears in the system journal. `seawall status` lists it. Seawall sends no message to anyone.

### CUJ 6: Verify the record without the tool

*   **Given**: An exported record and the fingerprint the operator stored off the machine.
*   **When**: A reviewer runs `scripts/verify_chain.py`.
*   **Then**: The script reports whether any line was edited, removed or reordered, and whether the last fingerprint matches the stored one.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Supported systems | Linux servers reached over SSH | Author's preference |
| Distributions | Debian 13 and Ubuntu 24.04 LTS | Review |
| Language | Rust for the tool and for the helper, a static binary ([check_library.md](check_library.md), "The Rust helper"). The helper was first a POSIX shell script | Author's preference (Rust). Owner (Rust helper) |
| On each target | Two accounts, the helper (a static Rust binary), one permission rule, a directory of saved states, temporary timers. No long-running program. | Review. Replaces the author's earlier "nothing installed" |
| Checks | The tool's own check files, built from closed lists | Author |
| Record | Append-only text files | Author |
| Separation on the tool's machine | Two services under separate users | Author |
| Lock-out guard | Scheduled reverse on the target, inside the helper | Review |
| License | Apache-2.0 | Author |
| Test range | Virtual machines, used for testing only | Author (virtual machines). Review (testing only) |
| Approval | An approver signs each plan's block with their own key, and the helper on the target applies only a plan that a key enrolled there signed ([check_library.md](check_library.md), "Approver-signed plans") | Owner |

### What the tool places on a target

| Item | Where | Purpose | Removed by |
| --- | --- | --- | --- |
| Account `seawall-read` | System account | Runs the helper in read-only mode | `seawall uninstall` prints the commands. The operator runs them |
| Account `seawall-write` | System account | Runs the helper to apply and reverse steps | Same |
| Home folders | `/var/lib/seawall-read` and `/var/lib/seawall-write`, owned by their accounts | Hold the accounts' SSH key files | Same |
| Key files | `/var/lib/seawall-read/.ssh/authorized_keys` and `/var/lib/seawall-write/.ssh/authorized_keys` | Hold the tool's read key and write key, with the options `restrict,command="set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND"`, so that a key runs only the helper | Same |
| Helper | `/usr/local/sbin/seawall-helper`, owned by root | The only program either account is allowed to run with elevated rights | Same |
| Permission rule | `/etc/sudoers.d/seawall` | Allows `seawall-read` to run `seawall-helper inspect` and `seawall-write` to run `seawall-helper apply`, `reverse` and `confirm`, and also the exact command `seawall-helper inspect helper_checksum`, with no wildcard, for the executor's gate. Each mode has a rule with arguments and a rule for the mode word alone, so that the helper refuses a mode with no further word with exit 64. No mode, an unknown mode and a mode of the other account match no rule and get sudo's refusal with exit 1 | Same |
| Saved states | `/var/lib/seawall-target/`, with the lock file `.lock` of the write modes and the folder `signed/` of the nonces of signed plans | Prior state for each applied step | `seawall-helper reverse` removes each after it restores the state. Uninstall removes the rest |
| Approvers file | `/etc/seawall-target/approvers`, owned by root, mode 0644 | The approver keys whose signature a signed plan needs ([check_library.md](check_library.md), "Approver-signed plans") | The operator, who wrote it. Seawall never writes it |
| Timers | Transient systemd timers `seawall-reverse-<plan id>.timer`, started with `systemd-run` | Lock-out guard | Unloaded when `confirm` stops them or when they fire |

The operator installs these with their own administrator access. The tool never installs or updates the helper. `seawall scope check` compares the installed helper's checksum with the one shipped with the tool and refuses the target if they differ.

### The helper

The helper is the trust boundary. It is a static Rust binary, built for `x86_64` and `aarch64` and checked against `helper/SHA256SUMS` ([check_library.md](check_library.md), "The Rust helper"). It keeps the modes, arguments and exit codes of the shell script it replaced. It has four modes:

*   `inspect <fact> [<argument>]`: prints one fact from a fixed list on one line, except `pending` and `approver_keys`, which print one plan id or one key per line, or `none` (and `approver_keys` prints `invalid <reason>` for an approvers file it refuses). Changes nothing: it writes no file, creates no temporary file and starts no long-running process.
*   `apply <step type> <parameters> <plan id> [<guard delay>]`: checks the parameters against the rules for that step type, reads the signed plan on standard input and checks it, saves the prior state under the plan id, schedules the reverse if a guard delay is given, and performs the step. Empty standard input is refused with `signature_missing`, so no plan runs unsigned. A signed plan that fails a check is refused with exit 64 and the line `seawall-helper: refused: <reason>`, before any change ([check_library.md](check_library.md), "Approver-signed plans", "The helper").
*   `confirm <plan id>`: cancels the scheduled reverse. The saved state stays, so that a later `reverse` can restore it.
*   `reverse <plan id>`: restores the saved state for that plan and removes it.

The command forms of `apply`, one for each step type, each a fixed number of words:

*   `apply ssh_disable_password_login <plan id> [<guard delay>]`
*   `apply account_lock <name> <plan id> [<guard delay>]`
*   `apply firewall_restrict_port <port> <allowed addresses> <plan id> [<guard delay>]`

Parameter rules: a port is a decimal from 1 to 65535 with no leading zero. The allowed addresses are 1 to 16 entries separated by commas. Each entry is an IPv4 or IPv6 address with an optional prefix length, in standard form: decimal octets with no leading zero, lower-case IPv6 groups with no leading zero and at most one `::`, and no IPv4 tail. A prefix length of 0 is refused, and so is an entry with host bits set past its prefix. An account name must appear in the helper's closed account list ("Closed lists") and must not be the two seawall accounts or root. The helper runs on the target and cannot read the check file, so the list lives in the helper, whose checksum the tool pins. A guard delay is a number of seconds from 30 to 3600 with no leading zero. Anything else is refused.

The account-list and not-root rules apply to the step parameters of `apply`. `inspect` checks the form of its argument only: an account name matches `^[a-z_][a-z0-9_-]{0,31}$`, a port is a decimal from 1 to 65535 with no leading zero, and a package name matches `^[a-z0-9][a-z0-9+.-]+$`. The helper checks every argument before it runs any command.

Exit codes:

*   0: the mode succeeded. For `inspect`, the fact is on stdout.
*   1: for `inspect`, the helper cannot read the fact: a command failed or printed an unexpected form. The helper never prints a guessed value. For `apply`, `confirm` and `reverse`, the mode failed and the target is as before: nothing changed, or the helper restored the saved state. One line on stderr gives the reason.
*   2: for `apply`, `confirm` and `reverse`, the mode failed and the target can be changed. The saved state stays for a later `reverse`. One line on stderr gives the reason.
*   64: the helper refused the input: no mode, an unknown mode, an unknown fact, a wrong number of arguments or an argument that breaks its rule, or a signed plan that fails a check. One line on stderr gives the reason, and no command runs.

A plan id matches `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, so it never starts with `-` or a digit. A guard delay is all digits, so it never passes as a plan id: `apply ssh_disable_password_login 300` is refused with exit 64. The saved state of a plan is the directory `/var/lib/seawall-target/<plan id>`, and its scheduled reverse is the systemd timer `seawall-reverse-<plan id>.timer`. The saved state of `account_lock` holds the `passwd -S` letter and the prior expiry date of the account, and the reverse restores both exactly, "never" included.

`apply`, `confirm` and `reverse` take an exclusive lock on `/var/lib/seawall-target/.lock`, so that a reverse started by the timer never runs at the same time as a `confirm` or a manual `reverse`. A reverse that the timer started waits for the lock with no time limit, because nothing retries it. The helper tells that run by its control group: a line of `/proc/self/cgroup` ends in `:/system.slice/seawall-reverse-<plan id>.service`, with the plan id of the reverse itself. A reverse over SSH runs in the session scope of `seawall-write`, under `/user.slice/`, and that account cannot move a process into a system service. When no line matches, the helper also counts a run whose PID is the `MainPID` of `seawall-reverse-<plan id>.service` as the timer's run, because the timer runs the helper as the main process of the service. Every other run waits at most 60 seconds and then exits 1. `confirm` takes the lock first, so a `confirm` that gets the lock after a waiting reverse of the timer exits 1, because the reverse ran. `apply` works in this order: it checks the input, refuses a plan id that has a saved state or a loaded timer, checks the precondition of the step type, and writes the prior state into a temporary directory that it then renames to the plan id. With a guard delay, it then schedules the reverse with `systemd-run --unit=seawall-reverse-<plan id> --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect`, which runs `seawall-helper reverse <plan id>`. When `systemd-run` fails, the step does not run, and `apply` stops the timer and the service of the plan id, which `systemd-run` can have created before it failed, so that they do not block a retry. Last, `apply` performs the step and checks that it took effect. A step that did not take effect is restored. `RemainAfterElapse=no` and `--collect` unload both transient units once the reverse ran, also when it failed, and the journal keeps its output. `confirm` stops the timer and its service, which also ends a reverse that the timer started and that still waits for the lock. A manual `reverse` stops them too, after it took the lock and before it restores, so that a waiting reverse of the timer never acts on a later `apply` of the same plan id. The timer's own run stops only the timer, because a stop of its service ends the run before it restores.

A reverse that exits 2, and an `apply` that exits 2 because the restore of a failed step failed, leave the marker file `reverse-failed` in the saved state. `confirm` exits 2 on a plan whose saved state holds the marker, and it leaves the units as they are, so a timer that is still loaded still runs its reverse. A later `reverse` that succeeds removes the saved state with the marker.

After the firewall step, `apply` reads `listening <port>` and accepts `non-local firewall=restricted` or `non-local firewall=blocked`, because both mean that no address outside the list can open a connection to the port. `blocked` is the result when the list holds no entry of any family that the listener serves, such as an IPv6-only list on a port that listens only on `0.0.0.0`. The firewall step adds the nftables table `inet seawall-<plan id>` to the running ruleset only. A reboot, or a `flush ruleset` that loads `/etc/nftables.conf`, removes it, and the re-test then finds the open port again. A transient timer does not survive a reboot either: after a reboot inside the guard delay, the saved state stays and `pending` lists the plan id.

A reverse restores a state in which the tool was connected, so a reverse does not use the guard.

### Closed lists

These are the lists of the tool today. They live in `crates/protocol`, and [check_library.md](check_library.md) extends them.

*   **Facts (inspect),** with the exact values that the helper prints: `ssh_password_login` (`enabled` or `disabled`, and `enabled` when `PasswordAuthentication yes`, or `KbdInteractiveAuthentication yes` with `UsePAM yes`, holds globally or in a `Match` block). `account_state <name>` (`absent`, `locked` or `unlocked`. `locked` means password-locked and expired, and any other state of an existing account is `unlocked`). `listening <port>` (`not-listening`, `local-only`, `non-local firewall=allowed`, `non-local firewall=restricted` or `non-local firewall=blocked`, for TCP). `package_version <name>` (the installed version or `not-installed`. The `dpkg` states `installed`, `triggers-pending`, `triggers-awaited`, `half-configured` and `unpacked` have the package's files on disk and count as installed. `not-installed` and `config-files` do not. Any other state, such as `half-installed`, exits 1). `helper_checksum` (64 hex digits of SHA-256). `pending` (the plan ids with a scheduled reverse or a saved state, one per line and sorted, or `none`). `os_release` (`<id> <version>`, the values of `ID` and `VERSION_ID` in `/etc/os-release`, for example `debian 13` or `ubuntu 24.04`. One pair of matching quotes around a value is removed, and each part must match `^[a-z0-9._-]+$`. The helper reads only `/etc/os-release`, with no fallback to `/usr/lib/os-release`, its link target on Debian and Ubuntu. A missing file, a missing or repeated key or a value of another form exits 1, so Debian testing and unstable, which have no `VERSION_ID`, exit 1). `approver_keys` (`<key id> <SHA256 fingerprint>` for each key of `/etc/seawall-target/approvers`, one per line, `none`, or `invalid <reason>`, [check_library.md](check_library.md), "Approver-signed plans"). The firewall part reads `nft list ruleset` and leaves out tables with `flags dormant`: `blocked` when an input chain with `policy drop` has no accept rule for the port, `restricted` when every such accept rule carries a source-address match, and `allowed` otherwise or when the helper is unsure. A `ct state` verdict map that accepts only `established` and `related` does not count as an accept rule. A rule limited to one address family by an `ip` or `ip6` header match counts only for that family. [helper/install.md](../../helper/install.md) lists the facts for the operator.
*   **Step types:** `ssh_disable_password_login` (reachability-affecting). `account_lock <name>`. It runs `usermod -L -e 1`, which locks the password and expires the account, so sshd refuses a key login too. `firewall_restrict_port <port> <allowed addresses>` (reachability-affecting). [helper/install.md](../../helper/install.md) gives what each step and its reverse run.
*   **Accounts that `account_lock` locks:** `admin`, `debian`, `guest`, `pi`, `test`, `ubuntu` and `user`. The helper holds this list, and the check file `default-account-unlocked.toml` uses the same one.
*   **Health types,** run from the tool's machine: `ssh_reconnect`. `tcp_connect <port>`. Each runs under a time limit and gives a pass, or a fail with a reason.
    *   `ssh_reconnect` makes a new SSH connection as `seawall-read` with the pinned host key and reads `helper_checksum`, as `scope_check` does. It passes when the checksum is the one of the helper that ships with the tool. It fails with `helper_checksum_mismatch`, with a reason of the read (`read_key_invalid`, `unreachable`, `host_key_mismatch`, `cannot_read`, `helper_refused`, `helper_failed`), or with `timeout`. Its limit is 20 seconds, below the 30-second call timer of a read, so a stalled call gives `timeout`.
    *   `tcp_connect` makes one TCP connection to the port on the target and closes it at once, with nothing sent. It passes when the connection opens, and fails with `connect_failed` or `timeout`. Its limit is 10 seconds, with the name lookup inside it.
    *   The `outputs` of the fix flow's record line hold `health`, `argument` (the port, or null), `passed`, `reason` (null for a pass) and `detail`. `detail` holds fingerprints, checksums and addresses, never key material.
    *   The fix flow does not check "from an allowed address" before it applies. The gateway cannot know the address that the target sees: behind NAT, such as the user-mode network of the range, the target sees another address than the gateway's local one. The health checks `ssh_reconnect` and `tcp_connect` after the apply, the guard delay and the reverse on a failed health check cover a firewall step that shuts the tool out. `tcp_connect` records the source address it used in `detail`.

### Check files

A check file is TOML with: `id`, `class`, `detect` (a fact and the value that counts as a finding), and for class reversible a `fix` (one step type with parameters) and a `health` (one or more health types). The reverse is always "restore the saved state" and is not written in the file. `crates/checks` loads the file and refuses any other key, at any level:

*   `id` matches `^[a-z0-9][a-z0-9-]{0,63}$`, and the file is named `<id>.toml`. `class` is `reversible` or `human-only`.
*   `detect.fact` is a fact of "Closed lists". `detect.arguments` lists 1 to 64 distinct arguments, each in the `inspect` form of the fact, for `account_state` and `listening`, and is refused for a fact that takes none. Each argument is one fact read.
*   `detect.finding` is a value that the fact can print. For `pending`, it is `none` or one plan id. `pending` prints one plan id per line, so a plan id finding matches when any line equals it, and `none` matches only `none`.
*   `package_version` has no `finding` and no `arguments`. Its `detect.below` is a table of 1 to 64 entries from package name to a table of 1 to 64 entries from distribution to fixed version, written `[detect.below.<package>]` with lines such as `"debian 13" = "1.1.3-0+deb13u1"`. A distribution is a value that `os_release` prints, `<id> <version>`, because a fixed version belongs to one release. A fixed version is a Debian version (`[epoch:]upstream[-revision]`). A package is a finding when its installed version is below the fixed version for the target's distribution, and `not-installed` is clean. A flat entry from package name to one fixed version is refused.
*   `fix.step` is a step type of "Closed lists". `ssh_disable_password_login` takes no parameter and needs `detect.fact = "ssh_password_login"`. `account_lock` takes no parameter: the account name is the argument of the finding. It needs `detect.fact = "account_state"`, and every argument in the helper's account list and not `root`, `seawall-read` or `seawall-write`. `firewall_restrict_port` takes `allowed`, a list of allowed addresses as one TOML string in the helper's comma-separated form, checked with the helper's rules. An empty entry, a trailing comma and a blank are refused. The port is the argument of the finding, and the step needs `detect.fact = "listening"`.
*   In a `reversible` file, `detect.finding` is a value that the step repairs, and any other value is refused: `enabled` for `ssh_disable_password_login`, `unlocked` for `account_lock`, and `non-local firewall=allowed` or `non-local firewall=restricted` for `firewall_restrict_port`.
*   `health` lists 1 or more distinct health types. `tcp_connect` takes the port of the finding, so it needs `detect.fact = "listening"`.
*   A `human-only` file with `fix` or `health` is refused, and so is a `reversible` file without `fix` or without `health`.

A failed read is `check_failed` with the reason `read_failed`, a value that the fact cannot print with `unexpected_value`, and a read whose argument the file does not list with `argument_not_in_file`. For `package_version`, the state also needs the read of `os_release` on the same target: when that read is missing, failed or of another form, the state is `check_failed` with the reason `no_distribution`, and when the file has no fixed version of the package for that distribution, it is `check_failed` with the reason `unknown_distribution`. It is never `clean`. The plan of a finding holds the words of the `apply` command form after the step type: none, the account name, or the port and the allowed addresses.

| Check file | Finding when | Class | Fix | Health |
| --- | --- | --- | --- | --- |
| `ssh-password-login.toml` | Password login is enabled | reversible | `ssh_disable_password_login` | `ssh_reconnect` |
| `default-account-unlocked.toml` | An account from the file's list exists and is not both password-locked and expired | reversible | `account_lock` | `ssh_reconnect` |
| `management-port-public.toml` | A port from the file's list listens on a non-local address and the firewall allows it | reversible | `firewall_restrict_port` | `ssh_reconnect`, `tcp_connect` |
| `package-below-fixed.toml` | A package from the file's list is below its fixed version for the target's distribution | human-only | None | None |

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

*   **The gateway service** is the only writer of the record. It runs checks itself over SSH as `seawall-read`. Two of its arguments name the scope file (`--scope <file>`) and the private key of `seawall-read` (`--read-key <file>`). Two more name the approvers files of the tool's machine, `--approvers <file>` and `--approvers-revoked <file>`, read at each `fix_approve` ([check_library.md](check_library.md), "Approver-signed plans"). It reads the scope file at each `scope_check`, `check`, `retest`, `fix_plan`, `fix_approve` and `fix_reverse` request, and the read key at each `scope_check`, `check`, `retest`, `fix_plan` and `fix_approve` request. At start it reads neither, unless the record leaves plans open: recovery then reads both to settle them ("Unfinished actions"). So an edit of the scope file needs no restart, and a missing file gives a refusal or a failed check instead of a failed start. The check files are built into the gateway, as the helper is, so the gateway takes no argument for them. For a fix it writes the intent, sends the plan to the executor, runs the health check, and writes the outcome. Two more arguments serve the fix flow, both optional: `--config <file>` (default `/etc/seawall/config.toml`), read at each `fix_plan` for the guard delay and the plan expiry, and `--executor-socket <path>` (default `/run/seawall-executor/executor.sock`). The packaged unit passes neither, because the defaults are the packaged paths. At start it takes an exclusive lock on the file `gateway.lock` in the record folder and holds it until it exits, so a second gateway on the same record exits with code 1. A second gateway on a socket that a gateway listens on also exits with code 1.
*   **The executor service** holds the write key and does one thing: it runs `seawall-helper` on the target named in a plan, as `seawall-write`. Its arguments are `--socket <path>`, `--write-key <file>`, `--scope <file>` and `--gateway-user <name>`, all required. It exits 2 for a usage error and 1 when it cannot start: an unknown `--gateway-user`, or a socket that another executor listens on (a stale socket is removed, as for the gateway). The details:
    *   Caller. At start it looks up the uid of `--gateway-user`. It reads the peer uid of each connection (`SO_PEERCRED` on Linux, `getpeereid` on macOS). Any other uid gets `{"ok":false,"error":"not_allowed","detail":null}`, and the connection closes before a request is read. The socket has mode 0666 because the executor's user cannot give it to the gateway's group, so the uid check is the gate.
    *   Framing. One JSON object per line, at most 64 KiB (`line_too_long`, then the executor closes the connection). A request line must arrive within 60 seconds of the connect or of the previous response, and a response must be taken within 60 seconds. It serves at most 8 connections at once. A connection over the limit gets `{"ok":false,"error":"busy","detail":null}`, and the connection closes before a request is read.
    *   Requests: `{"op":"apply","target":<name>,"plan_id":<id>,"step":<step type>,"params":[<word>...],"guard_delay":<seconds or null>,"block":<plan block>,"signature":<armored SSHSIG>}`, `{"op":"confirm","target":<name>,"plan_id":<id>}` and `{"op":"reverse","target":<name>,"plan_id":<id>}`. They become the helper commands `apply <step> <params...> <plan id> [<guard delay>]`, `confirm <plan id>` and `reverse <plan id>`. The executor writes the block and the signature of `apply` to the helper's standard input, which checks them, and refuses an `apply` without them, or with more than 8192 bytes of them, as `malformed_request`. Before it connects, the executor checks the words with the forms of `crates/protocol`, the ones the helper uses, so no word can split or carry a shell character: the plan id `^[A-Za-z_][A-Za-z0-9_-]{0,63}$`, a guard delay a JSON integer from 30 to 3600, and for `params` the words of each step type: none for `ssh_disable_password_login`, for `account_lock` an account of the helper's account list that is not `root`, `seawall-read` or `seawall-write`, and for `firewall_restrict_port` a port from 1 to 65535 and the full allowed-address form of "Check files".
    *   Target. A request names the target by `name` only. The executor reads the scope file at each request, so the host, the port and the pinned host key come from the operator's file, and a compromised gateway cannot point the write key at a host outside the scope.
    *   Gate. Before each mode, on one SSH session as `seawall-write` with the write key, it runs the gate of `scope_check`: the host key must equal the pin, and `seawall-helper inspect helper_checksum` must equal the SHA-256 of the shipped helper. Same timeouts (connect 10 seconds, the gate 30 seconds), output limit (64 KiB) and exit mapping. As in `scope_check`, any one-line value that is not the checksum of the shipped helper is `helper_checksum_mismatch`, also a value that is not a checksum at all. A gate that fails runs no mode. The mode command then has 90 seconds: the helper's 60-second lock wait plus the 30 seconds of a call. The session's inactivity timeout covers those 90 seconds.
    *   Reasons, in this order: `line_too_long`, `malformed_request` (not a JSON object or `op` not a string), `unknown_operation`, `malformed_request` (a missing field or a field of the wrong form), `scope_file_invalid`, `not_in_scope`, then the gate's `write_key_invalid`, `unreachable`, `host_key_mismatch`, `helper_checksum_mismatch`, `cannot_read`, `helper_refused` and `helper_failed`, then the mode's. A mode exit 1 is `mode_failed` (the target is as before), 2 is `mode_failed_changed` (the target can be changed and the saved state stays) and 64 is `helper_refused`. A failure before the mode command starts is `unreachable`. Once it has started, every other result is `no_result`: another exit status, no exit status, output over 64 KiB, a lost channel or connection, or the timeout. The target can then have changed.
    *   Responses: `{"ok":true,"error":null,"detail":null,"op":<op>,"target":<name>,"plan_id":<id>,"host_key":<SHA-256 fingerprint>,"helper_checksum":<sum>}`, or `{"ok":false,"error":<reason>,"detail":<text or null>}` with `host_key` and `helper_checksum` when the gate learned them. For `host_key_mismatch`, `detail` holds the pinned and the offered fingerprints.
    *   The executor writes no record line: the gateway is the only writer of the record. It logs one line for each request to standard error, with no key material.
*   **Roles** are two system groups, `seawall-operators` and `seawall-approvers`. The gateway reads the caller's user from the socket. A user is in a group when the group is the user's primary group or the user is in its member list. A member of the approvers group is an approver, also when it is in the operators group too. An approver can run every gateway operation. An operator can run `scope_check`, `check`, `status`, `fix_plan`, `plan_show`, `retest`, `stop` and `evidence_export`. Only an approver can run `fix_approve`, `fix_reverse` and `resume`. Any other user has no role.
*   **Messages** on both sockets are one JSON object per line: a request with `op` and its arguments, and a response with `ok` or `error` and a result. Gateway operations: `scope_check`, `check`, `status`, `fix_plan`, `plan_show`, `fix_approve`, `fix_reverse`, `retest`, `stop`, `resume`, `evidence_export`. Executor operations: `apply`, `confirm`, `reverse`. On the gateway socket, every request but an answered `plan_show` writes at least one record line, a `scope_check` of several targets writes one line for each target, a `check` writes one line for each check file and target, and a `retest` writes one line for each check file and target that it runs ("Re-test"). Every response after a written line carries `fingerprint`, the fingerprint of the last line the request wrote. A refused request gets `error` with one of these reasons, checked in this order: `line_too_long` (a line over 64 KiB, after which the gateway closes the connection), `no_role`, `malformed_request`, `unknown_operation`, `not_allowed` and `not_available` (an operation that this version does not build). The fields of `fix_plan`, `fix_approve` and `fix_reverse` are checked after `not_allowed`, as `malformed_request`. When the record write fails, the response is `record_failed` with no `fingerprint`, and the gateway opens the record again before the next request. The gateway reads the caller's user when it accepts a connection. It serves at most 64 connections at once, and at most 4 for each user, so one user cannot take the slots of another. It closes a connection over either limit before it reads a request. A request line must arrive whole within 60 seconds of the connect or of the previous response, so a line sent one byte at a time cannot hold a connection. The gateway closes a connection that misses that deadline, or that does not take a response for 60 seconds.
*   **Scope file.** The scope file is TOML of at most 1 MiB, with a list of `[[target]]` tables and no other key. Each target has `name` (`^[a-z0-9][a-z0-9.-]{0,62}$`), `host` (a DNS name or an IP address), `port` (default 22) and `host_key`, one OpenSSH public key line of type `ssh-ed25519`. An unknown key, a duplicate name, a bad value or another host-key type makes the whole file invalid.
*   **`scope_check`.** `{"op":"scope_check"}` checks every target of the scope file, one after the other in file order, and `{"op":"scope_check","target":"<name>"}` checks one. A `target` that is not a string is `malformed_request`. For each target, the gateway connects as `seawall-read` with the read key, accepts the target only when its host key equals the pinned key, comment left out, runs `seawall-helper inspect helper_checksum` and compares the result with the SHA-256 of the helper that ships with the tool. The connect has a timeout of 10 seconds and the whole call one of 30 seconds. The SSH calls run with no record lock held. Every record line has component `gateway` and action `scope_check`, and it never holds key material:
    *   A missing, unreadable or invalid scope file is refused as `scope_file_invalid`, and a named target that the file lacks as `not_in_scope`, with no connection. Each writes one `refusal` line, and the response is `{"ok":false,"error":<reason>,"fingerprint":<fp>}`.
    *   Otherwise the gateway writes one line for each target, and the response is `{"ok":true,"targets":[{"target":<name>,"state":"clean"|"refused"|"check_failed","reason":<reason or null>,"fingerprint":<fp>}...],"fingerprint":<fp of the last line>}`. A scope file with no target writes one `check` line with state `clean` and `outputs` `{"targets":0}`, and gives `targets` `[]`.
    *   A host key that differs is a `refusal` line with `host_key_mismatch` and the SHA-256 fingerprints of the pinned and the offered key. The connection ends before sign-in, so no command runs.
    *   A helper checksum that differs is a `refusal` line with `helper_checksum_mismatch`, the expected and the installed checksum. Any one-line UTF-8 value that is not the checksum of the shipped helper counts as a checksum that differs, also a value that is not a checksum at all.
    *   When both match, the line is a `check` with state `clean` and the host-key fingerprint and the checksum.
    *   When the tool cannot tell, the line is a `check` with state `check_failed` and a reason: `read_key_invalid` (no connection made), `unreachable` (a timeout, a refused connection or a failed sign-in), `cannot_read` (the helper exited 1), `helper_refused` (it exited 64) or `helper_failed` (any other exit, no exit status, output over 64 KiB, output that is not UTF-8, no value, or more than one line). A missing helper or `sudo` rule on the target makes `sudo -n` exit 1, which the record shows as `cannot_read` with the message from `sudo`. The state of a check file adds its own reasons, given in "Check files": `read_failed`, `unexpected_value`, `argument_not_in_file`, `no_distribution` and `unknown_distribution`. A one-line value that the fact does not allow is `unexpected_value`, not `helper_failed`.
    *   When a record write fails, the response is `record_failed`, and the remaining targets are not checked.
*   **`check`.** `{"op":"check"}` runs the check files against every target of the scope file, one after the other in file order, and `{"op":"check","target":"<name>"}` against one. A `target` that is not a string, `null` included, is `malformed_request`. Operators and approvers can run it. The check files are the four `*.toml` files of `checks-library/`, built into the gateway and run in file-name order. One key and one runtime serve the whole request, and the SSH calls run with no record lock held. Every record line has component `gateway` and action `check`:
    *   `scope_file_invalid` and `not_in_scope` are refused before any connection, as for `scope_check`. A scope file with no target writes one `check` line with state `clean` and `outputs` `{"targets":0}`, and gives `lines` `[]`.
    *   The gate of each target is the one of `scope_check`: one function serves both operations. When the host key and the helper checksum match, the gateway writes no line for the gate. A `host_key_mismatch` or a `helper_checksum_mismatch` writes the same `refusal` line as `scope_check`, and the target gets no further read and no check line. A gate read that fails writes one `check` line with state `check_failed`, `outputs` `{"reason":<reason>,"detail":<text>}` and no `check` key, and no check file runs on that target.
    *   On a target that passed the gate, the gateway reads `os_release` once when a file has `detect.fact = "package_version"`, and passes the read to the state of that file. For each file, it reads the fact once for each argument in file order, or once with no argument for a fact that takes none. A failed read is `check_failed` with `read_failed`.
    *   After a read of a target ends as `unreachable` or `host_key_mismatch`, the gateway connects to that target no more in this request. Each remaining read of the target is `check_failed` with `read_failed`, `read_reason` `unreachable` or `host_key_mismatch`, and the detail "not tried after an unreachable read" or "not tried after a host key mismatch". An unreachable target costs one timeout.
    *   Each check file on each target that passed writes one `check` line. Its state is `finding` when any read gives `finding`, else `check_failed` when any read gives `check_failed`, else `clean`. Its `outputs` are `{"check":<id>,"class":<class>,"fact":<fact>,"reason":<reason of the first check_failed read, or null>,"results":[...]}`. Each result is `{"argument":<argument or null>,"value":<value or null>,"state":<state>,"reason":<reason or null>}`. A failed read adds `read_reason`, the reason of the read, and `detail`, the first stderr line or the error text. An `unknown_distribution` result gives its text in `detail`. A `package_version` line also holds `os_release`, the value read or `null`. When that read failed, it holds `os_release_reason` and `os_release_detail` too, so the record says why the distribution is unknown.
    *   The response is `{"ok":true,"lines":[{"target":<name>,"check":<id or null>,"state":<state>,"reason":<reason or null>,"results":[...],"fingerprint":<fp>}...],"fingerprint":<fp of the last line>}`, one entry for each line written, in write order. A gate refusal has state `refused`, a failed gate `check_failed`, each with `check` null and `results` `[]`.
    *   With the four built-in files, a target that passed the gate takes at most 12 calls: the gate, `os_release`, `ssh_password_login`, seven `account_state` reads, `listening 8080` and `package_version`. At 30 seconds a call, one target takes at most 360 seconds, and a request for n targets at most n × 360 seconds.
    *   When a record write fails, the response is `record_failed`, and the gateway runs no further read or check.
*   **`fix_plan`.** `{"op":"fix_plan","target":<name>,"check":<check id>,"argument":<argument or null>}`, by an operator or an approver. A request can leave `argument` out. The gateway reads the configuration file: TOML of at most 64 KiB with `guard_delay_seconds` (30 to 3600) and `plan_expiry_seconds` (1 to 604800), both required. `record_dir` and `record_file_bytes` are allowed and ignored, and any other key makes the file invalid. Every line has component `gateway`, and every line of a plan has `corr` the plan id once the plan id exists:
    *   Refusals, each one `refusal` line, in this order, before any connection: `stopped` (the gateway is stopped), `config_invalid` (with the error in `detail`), `scope_file_invalid`, `not_in_scope`, `unknown_check` (no built-in check file with that id), `argument_not_in_file`, then, for a reversible file only, `target_busy` (the target has a plan that is pending and not expired, running, in plan state `reverse_failed`, or ended `unknown`, or another `fix_plan` of the target runs). The target is then reserved under the lock of the plan table, so two concurrent `fix_plan` of one target cannot both pass. `plan_id_failed` refuses a plan id that `/dev/urandom` cannot give. `argument_not_in_file` means, for a reversible file, that the plan of the check file for the argument is none. For a human-only file, it means that the argument is not one of `detect.arguments` for a fact that takes an argument, or is not null for a fact that takes none. For `package_version`, the arguments are the packages of `detect.below`.
    *   The gateway runs the gate and the one check file on the target as `check` does, with no lock held, and writes the same lines with action `fix_plan`. For a reversible file, when the result for the argument is `finding`, the plan is pending, and the check line's `outputs` gain `plan`: `{"plan_id","check","argument","step","params","reachability_affecting","guard_delay","health":[{"health","argument"}...],"expires"}`. The plan id is `p` and 16 lower-case hex digits from 8 bytes of `/dev/urandom`. `guard_delay` is the configured value for a reachability-affecting step and null for `account_lock`. `expires` is RFC 3339 UTC. The response is `{"ok":true,"plan":{...},"lines":[...],"fingerprint":<fp>}`, with `lines` in the form of `check`.
    *   A human-only file gets no reservation, no `target_busy` and no plan id, because its finding never becomes a plan. Its check line has `corr` null. When the result for the argument is `finding`, the gateway writes one `refusal` line with `not_reversible` and the advice in `detail`, and the response is `{"ok":false,"error":"not_reversible","detail":<advice>,"lines":[...],"fingerprint":<fp of the refusal line>}`, with `lines` in the form of `check`. For a `package_version` file the advice is `<package> <installed version> is installed, and <fixed version> fixes it on <distribution>`, with the fixed version of `detect.below` for the `os_release` of the line (CUJ 4). For any other fact it is `<fact> [<argument>] is <value>`. A check line with state `finding` opens a human-only pair for `retest` ("Re-test"), as a `check` line does.
    *   Otherwise (a gate refusal, a failed gate, a `clean` or `check_failed` result), no plan exists, the target is free, and the response is `{"ok":false,"error":"not_a_finding","lines":[...],"fingerprint":<fp>}`.
    *   A `stop` that arrives while the gate and the check run makes the gateway keep no plan: the insert of the plan checks the stop flag under the lock of the plan table, and the gateway writes a `refusal` line with `stopped` and `corr` the plan id.
    *   Plans live in memory in the gateway. A restart loses them, except the plans that recovery keeps in plan state `unknown` or `reverse_failed` ("Record", "Unfinished actions").
*   **`plan_show`.** `{"op":"plan_show","plan_id":<id>}`, by an operator or an approver, gives the plan block, `block_sha256` and the fix card of a plan, and writes no record line. A plan that recovery kept has no block and is `unknown_plan`. `fix_plan` builds the block and adds `block` and `block_sha256` to the plan ([check_library.md](check_library.md), "Approver-signed plans").
*   **`fix_approve`.** `{"op":"fix_approve","plan_id":<id>,"signature":<armored SSHSIG>}`, by an approver only. Refusals, each one `refusal` line with `corr` the plan id: `stopped`, `signature_missing`, `unknown_plan`, `plan_not_pending`, `plan_expired` (the plan is removed and the target is free), then the signature checks of [check_library.md](check_library.md), "Approver-signed plans": `signature_invalid` for a plan with no block, `approvers_file_invalid`, `key_unknown` or `signature_invalid`, `key_revoked` and `key_not_yours`, then `scope_file_invalid`, `not_in_scope` and `read_key_invalid`. The plan checks are made under the lock, the others with no lock held. Only then does the plan move from pending to running, under the lock. The move checks again that the plan is pending and not expired, then that the gateway is not stopped (`stopped`), then that fewer than 8 plans run (`executor_busy`), so a refusal leaves the plan pending. Each run holds at most one executor connection at a time, so the gateway stays within the executor's limit of 8. Then, in this order:
    1.  An `approval` line, action `fix_approve`, `outputs` the plan with the signer's `key_id`, `key_fingerprint` and `signature`. An `intent` line, action `apply`, `outputs` the plan. When either write fails, the response is `record_failed`, the plan is pending again, and nothing goes to the executor ("Write order").
    2.  `apply` to the executor with the plan's step, words and guard delay, its block and the signature. The plan keeps the guard delay of its `fix_plan`, so an edit of the configuration file after the plan does not change it.
    3.  After an `ok` apply, the health checks in the order of the file, `ssh_reconnect` with its 20 seconds and `tcp_connect` with its 10, on the scope's target with the read key. They stop at the first that fails. When all pass, `confirm` for a plan with a guard delay, then an `outcome` line, action `apply`, state `applied`, or `unknown` when `confirm` fails. When one fails, an `outcome` line, action `apply`, state `failed`, an `intent` line, action `reverse`, `reverse` to the executor and an `outcome` line, action `reverse`. The reverse runs even when its intent write fails, and no `confirm` goes out. So the guard timer of a plan with a guard delay is still armed, and a reverse that the state map gives `failed` is written `unknown` instead, with plan state `unknown` (CUJ 3).
    4.  An apply that is not `ok` writes one `outcome` line, action `apply`, with its state, and runs no health check, no `confirm` and no `reverse`.
    *   State map of an executor response: `ok` gives `applied` or `reversed`. No connection to the executor socket, a refusal before the mode (`busy` included), `mode_failed` and `helper_refused` give `failed`: the target is as before the request. `mode_failed_changed`, `no_result`, another reason, a lost connection or a timeout after the request was sent, and a response of another form give `unknown`. The gateway connects once for each request, writes one line and reads one line of at most 64 KiB, with a write timeout of 60 seconds and a read timeout of 180 seconds (the executor's 10, 30 and 90 seconds, plus margin). An `outcome` line's `outputs` hold `plan_id`, the executor responses and the health outputs.
    *   The guard timer on the target starts with the apply, and the health checks and `confirm` can outlast a short guard delay. Then the target reverses the step by itself, `confirm` fails, and the plan ends `unknown`.
    *   Plan states at the end: `applied`, `reversed`, `failed` (the step is not applied), `reverse_failed` (a reverse failed, no guard timer can reverse the step, the step is still applied, and its `outcome` line has action `reverse` and state `failed`) and `unknown`. `applied`, `reversed` and `failed` free the target. `reverse_failed` keeps it busy and the plan reversible by `fix_reverse`. `unknown` keeps it busy until `fix_reverse` or until the next start settles it (`recover.rs`).
    *   The response is `{"ok":true,"plan_id","target","state":<plan state>,"health":[...],"fingerprint"}`, with only the health checks that ran. When a write after the intent fails, the flow finishes and the response is `{"ok":false,"error":"record_failed","plan_id","state":<plan state>}`.
*   **`fix_reverse`.** `{"op":"fix_reverse","plan_id":<id>}`, by an approver only. Refusals, with `corr` the plan id: `unknown_plan`, `plan_not_applied` (the plan is not `applied`, `reverse_failed` or `unknown`, which includes a running plan), `target_busy` (another plan of the target is pending or running), `scope_file_invalid`, `not_in_scope` and `executor_busy`. The plan then moves to running under the lock, which checks its state again and that fewer than 8 plans run (`executor_busy`). Then an `intent` line, action `reverse` (the reverse runs even when this write fails), `reverse` to the executor and an `outcome` line, action `reverse`, with the state map above. The plan ends `reversed`, `reverse_failed` or `unknown`. The response is the one of `fix_approve` without `health`. A plan in state `unknown` can be reversed, because its apply intent authorises the reverse ("Write order"), and without it a target whose plan ended `unknown` with a saved state and no timer (`account_lock`) stays busy for good. Such a plan can also have no saved state on the target (a lost reply to an `apply` that never ran, or a failed `confirm` that the timer then reversed), and the helper's `reverse` then exits 1, which the executor reports as `mode_failed`. So a reverse of a plan in state `unknown` that changes nothing ends `unknown` (outcome state `unknown`), as a reverse with the timer armed does, and not `reverse_failed`. The next start reads `pending` and settles it.
*   **Stop.** `seawall stop` makes the gateway refuse new plans and finish no further steps of running ones. `seawall resume`, by an approver, clears it. The gateway operations are `{"op":"stop"}` (operator and approver) and `{"op":"resume"}` (approver only), with no field:
    *   Each writes one `control` line, action `stop` or `resume`, `target` and `corr` null, `outputs` `{"stopped":<bool after the request>,"was_stopped":<bool before>}`, then sets the flag. One lock only for control is held from the write of the line through the change of the flag, so two concurrent requests cannot write their lines in one order and set the flag in the other. A `stop` of a stopped gateway and a `resume` of a running one are answered `ok` and recorded. The response is `{"ok":true,"stopped":<bool>,"fingerprint"}`. A failed write is `record_failed` and does not change the flag.
    *   The flag lives in the plan table, under its lock. While it is set, `fix_plan` and `fix_approve` are refused with `stopped`, the first refusal of each. The move of a plan to running and the insert of a new plan check the flag again under the lock, so no pending plan is made and no plan starts while stopped. `fix_reverse` is not refused, and a running plan still runs its reverse after a failed health check: a reverse restores a state in which the tool was connected ("The helper"), which is what a stop is for. `scope_check` and `check` change nothing and are not refused.
    *   `fix_approve` reads the flag before it sends `apply`, before each health check and before `confirm`. Before `apply`, nothing goes to the executor: one `outcome` line, action `apply`, state `failed`, `outputs.stopped` true, and the plan ends `failed`. After an `ok` apply, no further health check and no `confirm`: one `outcome` line, action `apply`, state `unknown`, `outputs.stopped` true, with the health checks that ran. With a guard delay, the timer on the target reverses the step. The plan ends `unknown`, its target stays busy, and an approver can reverse it after `resume`.
    *   The stop lasts over a restart, because the packaged unit restarts on failure: at start, the last `control` line of the record decides whether the gateway starts stopped. No other file holds the state.
*   **One plan per target at a time.** The gateway refuses a second.

### Threat model

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The operator's account | View findings and create plans | Approve, unless the account is also an approver |
| The gateway service | Read facts from targets. Build the plan blocks that approvers sign. Send a plan that an approver signed to the executor. Stop writing the record | Apply a plan that no approver signed, or change a signed one, because it holds no approver key. Run anything on a target except the helper's modes. Rewrite the record before the last fingerprint stored off the machine |
| The executor service | Apply a plan that an approver signed, once, before its `not-after` time. Confirm or reverse an applied plan | Apply an unsigned or altered plan, replay a signed one, or use it on another target. Run arbitrary commands on a target |
| The whole machine | All of the above. When an approver signs on this machine with a key file, steal the file and its passphrase, then sign any plan. When an approver signs here with a hardware key, show one plan's card and pass another block to the key. Each touch then signs a plan of the attacker's choice | Sign a plan when approvers read and sign its block off the machine. Steal a hardware key. Run arbitrary commands on a target, unless the helper has a flaw |
| An approver's key, with its passphrase | Sign any plan for every target where the key is enrolled, until a person removes its line there | Reach a target without the gateway's and the executor's keys. Apply a step outside the helper's step types |
| A check file in a merged pull request | Name a step that approvers then sign. Turn a finding into a false clean through a wrong comparison | Reach a target without the helper's rules and an approver's signature |
| The helper has a flaw | Possibly run commands as root on that target | |

The remaining harm from a compromised machine is denial of service on targets. An attacker with the executor can undo signed changes or hold them back, and the gateway can lie about facts. The operator undoes the changes with their own access. When an approver signs on the machine, the attacker can also get its own plans signed. A hardware key there stops only the theft of the key.

[docs/threat-model.md](../threat-model.md) gives the operator this model with the trust boundaries and the limits that the range runs found.

### Record

*   **Line format.** UTF-8. One JSON object per line with these keys in this order: `v`, `installation`, `seq`, `time`, `corr`, `kind`, `component`, `target`, `action`, `inputs`, `outputs`, `state`, `prev`. No whitespace between tokens. Lines end with one line feed.
*   **Fingerprint.** `prev` is the SHA-256, in lower-case hexadecimal, of the previous line without its line feed. The first line uses 64 zeros. A new file's first line continues from the last line of the previous file.
*   **Kinds and states.**

| Kind | Written when | States |
| --- | --- | --- |
| `check` | A check ran | `finding`, `clean`, `not_checked`, `check_failed` |
| `intent` | Before an apply or reverse starts | none |
| `outcome` | After it ends | `applied`, `reversed`, `failed`, `unknown` |
| `refusal` | The gateway or helper refused a request | none. The reason is in `outputs` |
| `approval` | An approver approved a plan | none |
| `placed`, `removed` | A saved state or timer was created or removed on a target | none |
| `control` | An operator or an approver stopped the gateway, or an approver resumed it | none |

*   **Fix lines.** The `intent` and `outcome` lines of a fix have action `apply` or `reverse`, the `approval` line has action `fix_approve`, and all of them, with the `check` line of the plan, have `corr` the plan id.
*   **Write order.** An intent is written and flushed to disk before the action starts. If that write fails, the action does not start. An apply intent also authorises the reverse of that plan, so a later write failure cannot block a reverse.
*   **Unfinished actions.** At start, the gateway finds each intent with no outcome, asks the helper for `pending` on that target, writes an outcome from what it finds or `unknown` if it cannot reach the target, and refuses new plans for that target while the outcome is `unknown`. `crates/gateway/src/recover.rs` does it:
    *   Start order. Lock the record folder, open the writer, read the whole record with `evidence::read_chain`, set the stop state, run the recovery and write its lines, then bind the socket. No request runs before recovery ends. A record that cannot be read (also a broken chain or a malformed line), or a recovery line that cannot be written, ends the start with code 1 and `seawall-gatewayd: cannot read the record: <error>` or the error of the write: a gateway that starts anyway forgets the unfinished actions. systemd restarts it every 5 seconds, and it fails again until a person acts. The way back: run `seawall evidence verify` to find the damaged line, move the damaged record folder aside (keep it, and anchor it first when it can still be anchored), check each target's `pending` by hand, and start the gateway on a new record folder.
    *   The unsettled plans. Recovery groups the fix lines (kinds `intent` and `outcome`, actions `apply` and `reverse`) by `corr`, the plan id. A plan is unsettled when its last fix line is an `intent` (an interrupted apply, confirm or reverse: `confirm` runs between the apply intent and its outcome, so it has no intent of its own) or an `outcome` with state `unknown`. The action of that last line is the action to resolve. A plan whose last fix line is an `outcome` apply `failed` whose `outputs.apply` is an executor response with `ok` true is unsettled too, with action `reverse`: a health check failed, and the gateway stopped before the reverse intent, or both reverse lines failed to write. An `outcome` apply `failed` with no `ok` apply (a refused apply, or a stop before the apply) is settled. An `intent` that a later `intent` of the same plan follows is not resolved again.
    *   The map. For each target with an unsettled plan or a plan that ended `reverse_failed`, one target after the other, the gateway runs the gate of `scope_check` as `seawall-read` and then `inspect pending`, with the timeouts of a read. It writes one `outcome` line for each unsettled plan, action the action to resolve, `corr` the plan id, `inputs` `{"op":"recover"}` and `outputs` `{"plan_id","recovered":true,"pending":[<ids>] or null,"reason":<reason or null>}`. An invalid scope file, a target not in scope, an invalid read key, a failed gate or a failed read gives `unknown` with the reason. A plan id that `pending` lists gives `unknown`: the target holds a saved state or an armed timer of the plan. A plan id that it does not list gives `failed` for an apply and `reversed` for a reverse.
    *   Restored plans. A plan that recovery leaves `unknown` goes back into the plan table in plan state `unknown`, from the plan in the `outputs` of its apply intent and the line's `target`, with `expires` 0, because a plan in state `unknown` or `reverse_failed` never expires. So its target stays busy. A plan whose last fix line is an `outcome` reverse `failed` is settled by the same read: when `pending` lists it or the read fails, it goes back in plan state `reverse_failed` and no line is written. When `pending` does not list it, one `outcome` line, action `reverse`, state `reversed`, frees the target. A plan whose `outputs` do not parse is not kept: the outcome is still written, and the gateway logs one line to standard error. Plans in other states are lost at a restart. Recovery sends nothing to the executor.
    *   A plan that really ended `applied` but lost its outcome line (a crash after `confirm`, or a lost reply to a `confirm` that ran) keeps its saved state, because the state stays after `confirm` ("The helper"). `pending` lists it at every start, so it goes back in plan state `unknown` each time. The way out is `fix_reverse`, then a new `fix_plan` and `fix_approve`. A helper fact that tells an armed timer from a confirmed saved state is a follow-up.
*   **Secrets.** The tool handles no passwords. Key material never appears in `inputs` or `outputs`. Helper output is recorded as returned. The facts in the closed list contain no secrets.
*   **Tamper evidence.** Each command ends by printing the latest fingerprint. The last line of its output is `fingerprint: <fp>`, or `fingerprint: unknown` when the command did not learn it, and with `--json` the object has the key `fingerprint`, null when unknown. `seawall evidence anchor <file>` writes it to a file. The chain shows edits only against a fingerprint kept off the machine, and only if the operator keeps one.
*   **Format document.** [docs/evidence-schema.md](../evidence-schema.md) gives the format for a reviewer who has only the record, and how to run `scripts/verify_chain.py`.

### Re-test

A systemd timer runs `seawall retest`, which re-runs the checks behind closed findings. A finding is identified by check id and target.

*   **Closed finding.** A pair of target and check id is closed when the record holds a check line of the pair with state `finding` and, after it, either a check line of the pair with state `clean` or an `outcome` line, action `apply`, state `applied`, whose `corr` is the plan id in `outputs.plan.plan_id` of a check line of the pair. A check line of a pair is kind `check`, component `gateway`, action `check`, `fix_plan` or `retest`, a string `target` and a string `outputs.check`. Once a pair is closed, every later `retest` runs it, so a weakness that returns is reported at each run until it is closed again or its target leaves the scope file. A plan reversed after its apply leaves the pair closed, and the next run reports the finding again.
*   **Open human-only finding (CUJ 4).** A pair whose check id names a built-in check file of class `human-only`, that has a check line with state `finding` and whose latest check line is not `clean`. `retest` runs it too, so the timer writes the `clean` line that closes a package finding once the version changes. A `check_failed` line after the finding keeps the pair in the set.
*   **The operation.** `{"op":"retest"}`, with no field, by an operator or an approver, also while the gateway is stopped. The gateway reads its record with `evidence::read_chain` while it holds the writer lock (`record_unreadable` when it cannot), finds the pairs in `crates/gateway/src/retest.rs`, then loads the scope file (`scope_file_invalid`). It runs the targets in scope-file order: the gate of `scope_check`, then only the check files of that target's pairs, in file-name order, reading `os_release` only when one of them has the fact `package_version`. The lines are those of `check`, with action `retest`. A target that the scope file does not hold is not run and goes to `skipped`. A closed pair whose check id names no built-in check file is not run and goes to `skipped_checks` as `{"target","check"}`. With no pair to run, the gateway writes the one line of a scope file with no target, action `retest`, with `skipped` and `skipped_checks` added to its `outputs`. The response is the one of `check` with `skipped` and `skipped_checks` added. `seawall status` counts the lines with action `retest` (CUJ 5).
*   **The timer.** `packaging/seawall-retest.timer` (`OnCalendar=daily`, `RandomizedDelaySec=1h`, `Persistent=true`) starts `packaging/seawall-retest.service`, a `Type=oneshot` unit that runs `/usr/local/bin/seawall retest` as the user `seawall-retest`, a member of `seawall-operators`. `seawall retest` exits 1 when an entry is not `clean`, so the unit fails and the failure shows in the system journal (CUJ 5). An open human-only finding fails it at every run until a person fixes it.

### Test range

Range machines are virtual machines started by a development script. They are listed in a test scope file, have the helper and both accounts installed, and are checked and fixed through the gateway and executor like any target. Hardware virtualisation is needed to run the tests, not to run the tool.

The machines run unprivileged under QEMU with user-mode networking, so the range needs no root on its host. Each machine's SSH forward is bound to `127.0.0.1` of the range host. Each planted machine also has a loopback address of its own on the range host, `127.0.0.2` or `127.0.0.3` (the key `address` in `range/machines.toml`), with a second SSH forward and a forward of port 8080 on it. The health check `tcp_connect` connects to port 8080 of the target's `host`, so the fix range test names each planted machine by its address in a scratch copy of the scope file. The two machines need two addresses because both forward port 8080. QEMU holds the forwarded socket on the host, so the host completes the TCP handshake whatever the guest's firewall does: the range never sees a real `tcp_connect` failure, and the unit tests of the health checks cover `connect_failed` and `timeout`. The machines boot official cloud images and are provisioned with cloud-init. [range/README.md](../../range/README.md) describes the range host, the scripts and what is planted where.

In CI, range tests run on GitHub-hosted Linux runners, which expose `/dev/kvm` ([GitHub changelog, 2024-04-02](https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/)). The job user can open `/dev/kvm` only after a udev rule grants access. The `integration` workflow, `.github/workflows/integration.yml`, adds that rule and runs `scripts/check-integration.sh`, which runs the range tests for every change outside the light paths of AGENTS.md. CI never reaches the owner's first node. The SSH range on the first node is for local and builder runs only.

## Alternatives Considered

#### Nothing installed on targets, with permission rules listing commands

*   **Pros**: Nothing to install or audit on a target.
*   **Cons**: A permission rule can name a command. It cannot safely limit what the command's parameters do. The write account then equals full control.
*   **Reason for Rejection**: Review found that the containment claim does not hold without a check on the target. Replaced by the helper.

#### A long-running agent on each target

*   **Pros**: It acts when the tool is unreachable, and reports events at once.
*   **Cons**: Always running and listening, so it is itself exposed, and it must be patched on every target.
*   **Reason for Rejection**: The helper runs only when called over SSH and has no network interface.

#### Signed plans between gateway and executor

*   **Pros**: Another local process cannot forge a plan.
*   **Cons**: Both services run on one machine. The socket already admits only the gateway's user. A signature adds key handling without closing a path.
*   **Reason for Rejection**: Removed in review. A signature between two services on one machine stays rejected, because the helper is the check that matters. What is adopted is the approver's signature over the plan block, which the helper checks on the target ([check_library.md](check_library.md), "Approver-signed plans").

#### Checks from outside the network with a probe

*   **Pros**: Tests what the internet can reach, which is what an attacker sees.
*   **Cons**: Needs a second machine and a file exchange. Results cannot be re-run by the timer.
*   **Reason for Rejection**: Deferred. Seawall judges exposure from inside.

#### Copies of real servers for testing a fix first

*   **Pros**: A fix is tried before it touches the target.
*   **Cons**: A copy differs from its target. Building one needs base images and a package source. Here it serves one check.
*   **Reason for Rejection**: Deferred. Seawall applies only fixes whose reverse restores a saved state.

#### A benchmark with an AI attack agent

*   **Pros**: A public result that speaks to the product's purpose.
*   **Cons**: Brings an attack agent, a model credential and outbound access into a tool that otherwise needs none.
*   **Reason for Rejection**: Deferred.

#### A database index over the record

*   **Pros**: Fast queries.
*   **Cons**: Nothing in the tool needs them.
*   **Reason for Rejection**: Deferred until an interface needs it.

#### All eight product behaviors designed in one document

*   **Pros**: Matches the author's intent to build the whole product.
*   **Cons**: Two review rounds found that breadth left each mechanism undesigned.
*   **Reason for Rejection**: Each part of the product gets its own design document in `docs/designs/`.

#### Product directions set aside earlier

Hidden instructions in decoy pages to identify AI agents ([NebuSec](https://nebusec.ai/research/artexpot/), see Q3). A feed of attacker fingerprints ([andpalmier](https://andpalmier.com/posts/agentic-frameworks-beyond-artex/), see Q3). Integrity monitoring for coding-agent configuration. General code scanning. The reasons are in the author's landscape research and the investigation notes, which are kept outside this repository.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Privacy.** The tool sends nothing off its machine.
*   **Rollback.** Every applied step has a saved state on the target and a reverse.
*   **Uninstall.** `seawall uninstall` reverses nothing on a target: a step that stays applied stays. It lists every `placed` event without a matching `removed` event and prints the commands that remove the helper, rule, accounts, the accounts' home folders with their key files, and saved states, after a command that stops the guard timers. On the tool's machine it disables the units and removes the tool's own files: the unit files, `/etc/seawall/`, the keys, the sysusers file, the service users and groups and the programs. It keeps the record, given to root, so that it stays checkable without the tool (CUJ 6). A second run removes nothing.
*   **Upgrade.** The record's schema version is checked at start. An upgrade never rewrites past lines. A new helper version is installed by the operator, and the tool refuses a target whose helper checksum it does not expect.

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A flaw in the helper | Commands run as root on a target | Rust with no unsafe code of its own, closed parameter rules, tests for refused input, outside review before first release | Not removed. |
| The tool's machine is compromised | Signed changes reversed or held back, facts misreported | The helper limits what can be done, and applies only a plan whose block an enrolled approver key signed | Denial of service on targets. Signed plans, when an approver signs on the machine. |
| An approver key is stolen | Plans signed for every target where the key is enrolled | Enrollment by a person with root on each target, revocation on the tool's machine and removal on the targets, the plan's expiry | When an attacker also holds the executor, plans that the key signed reach a target until its line is removed there. |
| A fix cuts SSH access | The tool cannot reverse it | Lock-out guard on the target | A fault in the target's timer service. Named on the fix card. |
| A fix breaks something the health check does not test | Outage | Approval required. Fix card states what is not tested | Depends on the approver. |
| The operator never stores a fingerprint off the machine | Record edits go undetected | Printed after every command | Not removed. |
| The author's range flatters the tool | Range tests prove less than they appear to | Stated as a limit of G5 | Not removed. |
| One maintainer | Slow fixes to the tool | Small scope | Not removed. |

--------------------------------------------------------------------------------

### Additional Resources

The other designs in `docs/designs/`: [check_library.md](check_library.md), [domain_assessment.md](domain_assessment.md) and [models_local_operation.md](models_local_operation.md).

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are relative to the repository root. The program is named `seawall`.

### Dependencies

The versions were checked on 2026-12-18. [docs/dependencies.md](../dependencies.md) lists each library with its features, its users, its license and the newest release on that day.

| Need | Library | Checked that it exists | Version |
| --- | --- | --- | --- |
| SSH client | `russh` | Yes | 0.66.2 with `default-features = false` and the features `ring` and `cipher-aes-gcm`. It keeps curve25519 key exchange, chacha20-poly1305, AES-GCM and `ssh-ed25519` keys, with no C build of `aws-lc-rs` |
| Async runtime | `tokio` | Yes, required by `russh` | 1.54.2 with the features `rt`, `net` and `time` |
| Fingerprint, helper checksum | `sha2` | Yes | 0.11.3 |
| JSON | `serde`, `serde_json` | Yes | `serde_json` 1.0.157 with its `float_roundtrip` feature, and `serde` 1.0.230 with its `derive` feature for the scope file and the check files. The `float_roundtrip` feature makes a float print the same after a parse, which the chain check needs |
| TOML | `toml` | Yes | 1.2.3 with `default-features = false` and the features `std`, `parse` and `serde` |
| Command line | `clap` | Yes | 4.6.10 with its feature `derive` |
| SSH keys of `init`, the approver's key, plan signatures | `ssh-key` | Yes, already used through `russh` | 0.7.0 with `default-features = false` and the features `std` and `ed25519`, and in the command line `encryption` for the passphrase of the approver's key |
| Plan signature check | `ed25519-dalek` | Yes | 3.0.0 with `default-features = false`, in `protocol`, and in the tests of the helper and the gateway |
| Passphrase prompt without echo | `rpassword` | Yes | 7.5.5, in the command line |
| Random keys and the installation identifier | `rand` | Yes | 0.10.5. `rand::rng()` is a cryptographic generator seeded from the operating system |
| Caller's user and groups, record lock, owners and modes of `init` | `nix` | Yes | 0.32.0 with the features `fs`, `socket` and `user` in the gateway, `socket` and `user` in the executor, and `fs` and `user` in the command line |

The `ring`, `russh` and `curve25519-dalek` crates pull older versions that the workspace cannot remove: `getrandom` 0.2.17 (from `ring`), `nix` 0.31.4 (from `russh-cryptovec`) and `syn` 2.0.119 (from the proc macros of `curve25519-dalek`, `delegate` and `enum_dispatch`). `deny.toml` skips these three in its duplicate check, and checks only the Linux and macOS targets, since the tool runs on Linux.

Crate order, each depending only on those before it: `evidence`. `checks`. `gateway` (uses both). `executor`. `cli`.

### Target Files to Create/Modify

#### 1. Repository root

*   `Cargo.toml` (Create): workspace.
*   `Cargo.lock` (Create): produced by the first build and committed.
*   `rust-toolchain.toml` (Create): pins the compiler.
*   `LICENSE` (Create): Apache-2.0.
*   `README.md` (Create): what the tool claims and does not claim. A link to the install steps in `docs/install.md`.
*   `SECURITY.md` (Create): how to report a flaw.
*   `CONTRIBUTING.md` (Create): contribution terms.
*   `deny.toml` (Create): allowed licenses.
*   `.github/workflows/ci.yml` (Create): runs `scripts/check.sh` (build, unit tests and lint) on pull requests, in the merge queue and on pushes to `main`, on a GitHub-hosted runner, with sccache on the GitHub Actions cache. Range tests run where "Test range" says.
*   `CLAUDE.md` (Create): points to `AGENTS.md` and `llms.txt`, for tools that read `CLAUDE.md` and not `AGENTS.md`. It holds no rule of its own.
*   `llms.txt` (Create): an index of the documents in the llms.txt convention, one link and one line each.
*   `crates/README.md` and `scripts/README.md` (Create): what the folder holds, its entry points, its test command and the design sections or rules it serves.
*   `.github/workflows/integration.yml` and `scripts/check-integration.sh` (Create): the `integration` workflow and its script. They run the range tests on a GitHub-hosted Linux runner, as "Test range" says. They are gate files of AGENTS.md.
*   `.github/workflows/records.yml` (Create): runs the record checks of `scripts/merge.sh` (`--check-only`, from the copy on `main`) on pull requests and in GitHub's merge queue, so that the queue refuses a pull request whose records do not hold. The job is skipped while a pull request is a draft and runs when it is marked ready. `scripts/merge.sh` stays the gate.
*   `.github/workflows/release.yml` (Create): on a pushed version tag `vX.Y.Z`, rebuilds both helpers, checks them against `helper/SHA256SUMS` and publishes a GitHub release. Its job `publish`, which runs no build, has `contents: write`, and its build job has `contents: read`. `CONTRIBUTING.md` says how a release is made.

#### 2. `helper/`

*   `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` (Create): the SHA-256 lines of the helper binaries that `crates/helper` and `crates/xtask` build ([check_library.md](check_library.md), "The Rust helper").
*   `helper/sudoers.d/seawall` (Create): the permission rule.
*   `helper/install.md` (Create): steps for the operator: create both accounts, install the helper and rule, install the tool's two public keys.
*   `helper/README.md` (Create): the files of the folder, its test command and its design sections.
*   `helper/tests/refused_input.sh` (Create): cases the helper must refuse: unknown mode, unknown step type, port out of range, malformed address, account not in an allowed list, the seawall accounts, root, extra arguments, shell metacharacters in any parameter. It prints the list (`--list`), and the tests of `crates/helper` run the cases.

#### 3. `crates/evidence/`

*   `crates/evidence/Cargo.toml` (Create): crate definition.
*   `crates/evidence/README.md` (Create): the files of the crate, its test command and its design sections.
*   `crates/evidence/src/lib.rs` (Create): `read_all`, `verify_chain` and `read_chain`, which checks the chain and passes each parsed line to a function in one pass, so the fingerprint covers exactly the lines read. The design's `append` is `Writer::append` in `writer.rs`.
*   `crates/evidence/src/event.rs` (Create): kinds, states and key order.
*   `crates/evidence/src/writer.rs` (Create): `Writer::open` and `Writer::append`: serialise, append, flush, rotate by size.
*   `crates/evidence/tests/chain_tests.rs` (Create): cases: edited line, removed line, swapped lines, continuation across two files. It also writes the fixed sample with the crate, compares it byte for byte, and verifies it with `verify_chain`. With `scripts/tests/test_verify_chain.sh`, which runs `scripts/verify_chain.py` on the same sample, it shows that the crate and the verifier agree byte for byte.
*   `crates/evidence/tests/sample/` (Create): the fixed sample, a record of seven lines in two files, and its last fingerprint in the anchor file format.
*   `scripts/verify_chain.py` (Create): standalone verification, standard library only.
*   `docs/evidence-schema.md` (Create): the format.
*   `scripts/tests/test_verify_chain.sh` (Create): CUJ 6 as a scripted test. It runs `scripts/verify_chain.py` on the sample and on edited copies of it.

#### 4. `crates/checks/` and `checks-library/`

*   `crates/checks/Cargo.toml` (Create): crate definition.
*   `crates/checks/src/lib.rs` (Create): load and validate a check file. Turn a fact's value into a state. Build a plan from a finding.
*   `crates/checks/tests/format_tests.rs` (Create): cases: unknown fact, unknown step type, missing fix on a reversible file, fix present on a human-only file.
*   `crates/checks/README.md` (Create): the files of the crate, its test command and its design sections.
*   `checks-library/ssh-password-login.toml` (Create).
*   `checks-library/default-account-unlocked.toml` (Create).
*   `checks-library/management-port-public.toml` (Create).
*   `checks-library/package-below-fixed.toml` (Create): ships with the one package the range plants.
*   `checks-library/README.md` (Create): what the folder holds, one line per file, and its test command.
*   `crates/checks/tests/library_tests.rs` (Create): loads every file of `checks-library/` and holds each to its row of "Check files" and to what `range/README.md` and `range/machines.toml` plant.

#### 5. `crates/gateway/`

*   `crates/gateway/Cargo.toml` (Create): crate definition, with the binary `seawall-gatewayd` and a library target.
*   `crates/gateway/src/lib.rs` (Create): the library target with the public modules `scope` and `read`, which the gateway's binary and the executor share, so both check a target the same way, and `approvers`, which only the gateway uses.
*   `crates/gateway/README.md` (Create): the arguments of `seawall-gatewayd`, the files of the crate, its test command and its design sections.
*   `crates/gateway/src/main.rs` (Create): the service, its socket, caller identity, the record writer and the refusals.
*   `crates/gateway/src/scope.rs` (Create): the scope file and its checks, the lookup by name, the host-key pin and its SHA-256 fingerprint, and the expected helper checksums: `expected_helper_checksums()` gives the lines of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`, built into the gateway.
*   `crates/gateway/src/read.rs` (Create): runs `seawall-helper inspect` over SSH as `seawall-read` for any fact of the closed list. It checks the fact and its argument with the forms of the helper before it connects, pins the host key, applies the timeouts and maps the exit status to a reason. It has separate public functions to connect (pin, SSH user, key, session config), to read the gate's `helper_checksum` on a connected session and to run one command on it with a timeout, which the executor uses as `seawall-write`.
*   `crates/gateway/src/check_flow.rs` (Create): runs check files and writes `check` events.
*   `crates/gateway/src/fix_flow.rs` (Create): plan, approval, intent, call to the executor, health check, outcome, reverse. It holds the configuration file, the plan table with its reservation, expiry and busy targets, the plan id, the executor client, the state map and the run of `fix_approve` and `fix_reverse` against a trait for the executor, a trait for the health checks and a record write, so its unit tests fake each one.
*   `crates/gateway/src/retest.rs` (Create): the pairs of target and check id that `retest` runs ("Re-test"), as a pure scan of the record lines, and the closed pairs whose check id names no built-in check file.
*   `crates/gateway/src/recover.rs` (Create): unfinished actions at start. The scan of the record into the unsettled plans, the plans to keep and the stop state, and the map from a read of `pending` to an outcome state, against a trait for the read, so its unit tests fake it.
*   `crates/gateway/src/approvers.rs` (Create): reads `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` at each `fix_approve` and checks the signature, the key's user and its revocation before any target call ([check_library.md](check_library.md), "Approver-signed plans", "The gateway").
*   `crates/gateway/tests/support/signing.rs` (Create): signs plan blocks for the tests of the gateway.
*   `crates/gateway/src/health.rs` (Create): the two health types, `ssh_reconnect` and `tcp_connect`, each with its time limit and its outcome. Its unit tests cover a pass, a fail and a timeout of each against the test SSH server and a local listener. The test SSH server is in `crates/gateway/tests/support/ssh_server.rs`, shared with `gateway_tests.rs`.
*   `crates/gateway/tests/gateway_tests.rs` (Create): cases: target not in scope. Non-approver approves. Second plan for a busy target. Record write fails before apply. Stop then resume. The cases are target not in scope, the host-key and helper-checksum cases of `scope_check` against a test SSH server, non-approver approves, the framing, no role, malformed requests and a failed record write. The cases of `check` against the test SSH server: a finding, a clean target, a failed read (`check_failed`), a refused host key, a refused helper checksum, a target not in scope, an empty scope file and a `target` that is not a string. The fix cases against the test SSH server and a fake executor on a Unix socket: non-approver approves, second plan for a busy target, record write fails before apply, a failed health check that reverses, passed health checks and a reverse, a plan that expires, a `fix_plan` with no finding and the `fix_plan` refusals. The `fix_plan` of a human-only file: `not_reversible` with the advice, `not_a_finding` at or above the fixed version, and `argument_not_in_file` with no connection. Stop then resume comes with `stop` and `resume`: a stop by an operator, the `stopped` refusals, a restart on the same record that is still stopped and a resume by an approver. A resume by an operator is refused and recorded. An unfinished action found at start: an apply intent with no outcome, settled `unknown` or `failed` from `pending`, and `unknown` for a target that is not reachable. `retest`: a weakness that returns after a fix (CUJ 5), with the exact helper commands, no closed finding, a package finding that `retest` reports until the version changes (CUJ 4), a check id with no built-in check file (`skipped_checks`), a target that left the scope file (`skipped`), a target that fails the gate, `scope_file_invalid`, `retest` while stopped and `record_unreadable`.

#### 6. `crates/executor/`

*   `crates/executor/Cargo.toml` (Create): crate definition, with the binary `seawall-executord`. It uses the `scope` and `read` modules of the gateway crate.
*   `crates/executor/README.md` (Create): the arguments of `seawall-executord`, the files of the crate, its test command, its design sections and that its socket is for the gateway only.
*   `crates/executor/src/main.rs` (Create): the service. Socket open to the gateway's user only. Runs the gate and then the helper's `apply`, `confirm` or `reverse` over SSH, as the executor bullet of "Processes on the tool's machine" says.
*   `crates/executor/tests/executor_tests.rs` (Create): runs `seawall-executord` in a temporary folder with a test SSH server on `127.0.0.1` that accepts only `seawall-write`. Cases: connection from another user refused, the socket mode 0666, unknown operation refused, a malformed request, a line over 64 KiB, a target not in scope, a missing scope file, a missing write key and an unknown `--gateway-user`. `apply` (each step type, with and without a guard delay), `confirm` and `reverse` run the gate command and then the exact mode command. A host key mismatch, a helper checksum mismatch and a gate exit 1 run no mode command. Mode exits 1, 2 and 64 and a mode channel with no exit status give `mode_failed`, `mode_failed_changed`, `helper_refused` and `no_result`.

#### 7. `crates/cli/`

*   `crates/cli/Cargo.toml` (Create): crate definition.
*   `crates/cli/README.md` (Create): the files of the crate, its test command, its design section and a link to `docs/agents.md`.
*   `crates/cli/src/` (Create): the command line. `main.rs` holds the parser and the dispatch, and each command group has its file in `src/commands/`. Setup and record: `init` (creates the installation identifier and the two SSH key pairs, each readable only by its service user), `key create` and `key show` (the approver's signing key, in `src/commands/key.rs`), `scope check`, `evidence verify`, `evidence export <dir>`, `evidence anchor <file>`. Checks: `check [--target <name>]`, `status`. Fixes and control: `fix plan <target> <check> [<argument>]`, `fix approve <plan>...`, `fix export <plan>... --out <folder>`, `fix reverse <plan>`, `retest`, `stop`, `resume`, `uninstall`. Every command accepts `--json`. The commands work as follows:
    *   Output. Without `--json`, the result goes to standard output in lines, an error goes to standard error as `seawall: <text>`, and the last line of standard output is `fingerprint: <fp>` or `fingerprint: unknown`. With `--json`, a global flag that goes before or after the command words, standard output is one JSON object on one line with `ok`, `error` (a reason or null), `detail` (text or null), the fields of the command and `fingerprint` (null when unknown). The exit code is 0 when the command did what it asked and, for `scope check`, `check`, `retest` and `status`, every result is `clean`, 2 for a usage error, and 1 otherwise.
    *   `init [--etc <dir>] [--keys <dir>] [--record <dir>] [--gateway-user <name>] [--executor-user <name>]`, with the defaults `/etc/seawall`, `/var/lib/seawall/keys`, `/var/lib/seawall/record`, `seawall-gw` and `seawall-exec`. It looks up both users first. It refuses with `already_initialised`, and changes nothing, when `<etc>/installation`, `<keys>/gw`, `<keys>/exec`, `<keys>/read.pub` or `<keys>/write.pub` exists, so it never replaces a key. It creates `<keys>/gw/read` (folder 0700, file 0600, owner the gateway user and its primary group) and `<keys>/exec/write` (the same modes, owner the executor user): unencrypted Ed25519 keys in the OpenSSH format with the comments `seawall-read` and `seawall-write`. Their public lines go to `<keys>/read.pub` and `<keys>/write.pub` (0644) for the targets. Last, a random UUID version 4 goes to `<etc>/installation` (0644), the value of the gateway's `--installation`. A failed step removes what the run created. It prints `installation:`, `read key:` and `write key:` (JSON `installation`, `read_key`, `write_key`) and the fingerprint of the record folder, 64 zeros when the folder is missing. It writes no record line.
    *   `scope check [<name>] [--socket <path>]`, default `/run/seawall/gateway.sock`, sends `scope_check` to the gateway and prints `<name> <state> [<reason>]` for each target and the response's fingerprint. The write has a timeout of 60 seconds and the read one of 660 seconds, which assumes at most 20 targets at the gateway's 30 seconds each, plus a minute. A refusal prints `scope check refused: <reason>`. A failed connection or a timeout is `gateway_unreachable`, and a response that is not of the gateway's form is `bad_response`. With `--json`, the output is the gateway's response with any missing `error`, `detail` and `fingerprint` set to null.
    *   `evidence verify [--record <dir>]` checks the chain and prints `record: whole`, or the reason `record_io`, `record_malformed` or `record_broken` with the file and line. Comparing with an anchor stays with `scripts/verify_chain.py --anchor`.
    *   `evidence export <dir> [--record <dir>]` creates `<dir>` (0700), which must not exist (`export_exists`), copies the record files byte for byte and checks the copy. It prints `exported <n> files to <dir>` (JSON `dir`, `files`) and the fingerprint of the copy. A copy that does not verify is removed.
    *   `evidence anchor <file> [--record <dir>]` checks the chain and writes the last fingerprint and a line feed to `<file>.tmp`, then renames it over `<file>`, so an old anchor is replaced whole or not at all. A record that does not verify writes nothing. It prints `anchor: <file>` (JSON `anchor`).
    *   The evidence commands and the fingerprint of `init` read the record folder themselves and check it once more after 100 ms when the first check fails, since the gateway can be in the middle of an append. The gateway operation `evidence_export` stays `not_available` until a later task.
    *   `check [--target <name>] [--socket <path>]`, default `/run/seawall/gateway.sock`, sends `{"op":"check"}`, with `target` when `--target` is given, through the exchange of `scope check`. The write has a timeout of 60 seconds and the read one of 7260 seconds: 20 targets at the gateway's bound of 360 seconds each, plus a minute. A response line over 16 MiB is `bad_response`: 20 targets × 12 reads × 64 KiB of `detail` is 15 MiB, plus room for the JSON. The response follows the `scope check` rules for `ok`, `error` and `fingerprint`, and an accepted one has an array `lines` whose entries have a string `target`, a string or null `check`, a string `state` and a string or null `reason`. `results` is passed through. It prints `<target> <check> <state> [<reason>]` for each entry in response order, with `-` for the null `check` of a gate entry, and the response's fingerprint. A refusal prints `check refused: <reason>`, and a refusal with no fingerprint prints `fingerprint: unknown`. After a timeout, the text says that `status` shows the states that the gateway has written so far. The exit code is 0 when every entry is `clean`, also with no entry.
    *   `status [--record <dir>]` reads the record folder itself, not the socket: the gateway operation `status` stays `not_available`. It checks the chain and reads the lines in one pass with `read_chain`, and once more after 100 ms when the first read fails. It keeps the latest line, in record order, of each pair of target and check id among the lines with kind `check`, component `gateway`, action `check` or `retest`, a string `target` and a string `outputs.check`, so a weakness that `retest` finds again shows (CUJ 5). Gate lines, `scope_check` lines, the check lines of `fix_plan` and refusals do not count. It prints `<target> <check> <state> [<reason>]` for each pair, sorted by target and then check id, with `outputs.reason` as the reason, and the last fingerprint of the record read (JSON `checks`, each with `target`, `check`, `state`, `reason`, `seq` and `time`). A record that does not verify gives a reason of the record and no state. The exit code is 0 when every pair is `clean`, also with no pair.
    *   The fix and control commands are in `crates/cli/src/commands/fix.rs` (`fix plan`, `fix approve` and `fix reverse`) and `crates/cli/src/commands/control.rs` (`stop` and `resume`). Each takes `--socket <path>`, default `/run/seawall/gateway.sock`, sends one request through the exchange of `scope check` and follows its rules for `ok`, `error`, `fingerprint`, `gateway_unreachable` and `bad_response`. The write has a timeout of 60 seconds, and a response line over 1 MiB is `bad_response`: one check file on one target reads at most 9 facts of 64 KiB of `detail`. The command line checks neither a plan id nor a check id, and the gateway refuses a bad one (`unknown_plan`, `unknown_check`). It checks no role either: the gateway refuses with `not_allowed`. After a timeout, the text of `gateway_unreachable` says that the gateway can still be running the request and that the record shows the lines that it wrote, and for `fix approve` and `fix reverse` that the plan can still be running and that the plan id's `outcome` line gives its end.
    *   `fix plan <target> <check> [<argument>]` sends `{"op":"fix_plan","target","check","argument"}`, with `argument` null when it is left out. A finding is one target, one check id and one argument, the three fields of `fix_plan`. Its argument is the `argument` of a result with state `finding` in `seawall check --json`. The read has a timeout of 420 seconds: the 360 seconds of one target in `check`, plus a minute. An accepted response has a `fingerprint`, `lines` in the form of `check`, and `plan` with a string `plan_id`, `check`, `step` and `expires`, a string or null `argument`, `params` an array of strings, a bool `reachability_affecting`, `guard_delay` an integer or null, and `health` an array of objects with a string `health` and a string or null `argument`. A step type or a health type outside "Closed lists", or a step with the wrong number of words, is `bad_response` with the plan id in `detail`, because the command line and the gateway ship together, and the person can still approve the plan or let it expire. It prints the fix card: the check lines of `lines`, `plan: <id>`, `target: <target>` (from the command line, since the plan holds no target), `finding: <check> <argument or ->`, `what changes:` and `what can break:` from a table of the three step types with the words of `params`, one `health check: <type> [<argument>]` line for each health check with what it tests and what it does not test, `guard delay: <n> seconds` with the text that the target reverses the step by itself when the tool does not confirm it in time (CUJ 3) or `guard delay: none` with the text that the step cannot cut the tool's access, `reverse: seawall fix reverse <id>` by an approver, which restores the saved state, `approve: seawall fix approve <id>` by an approver before `expires`, and the fingerprint line. With `--json`, the output is the response with `target` added and any missing `error`, `detail` and `fingerprint` set to null, without the card text. Exit 0 when the gateway made a plan. `not_a_finding` prints the check lines of `lines`, then `fix plan refused: not_a_finding`, exit 1. `not_reversible` prints the check lines of `lines`, then `advice: <detail>`, then `a person must fix this: seawall applies no fix for a human-only check`, then the fingerprint line, and `fix plan refused: not_reversible`, exit 1. A `not_reversible` response with no string `detail` prints no `advice:` line. Every other refusal prints `fix plan refused: <reason>`, exit 1.
    *   `fix approve <plan>... [--key <file>] [--signer ssh-keygen] [--signatures <folder>]` and `fix export <plan>... --out <folder>` are in `crates/cli/src/commands/approve.rs`. Both first send `{"op":"plan_show","plan_id"}` for each plan, check that the block's SHA-256 is `block_sha256` and that the block names the plan id and the target, and print the fix card from the block. `fix export` then writes each block to `<folder>/<plan id>.plan`. `fix approve` takes one armored SSHSIG with the namespace `seawall-plan` for each block: signed with the key file (`--key`, default `~/.config/seawall/approver_ed25519`), signed by `/usr/bin/ssh-keygen -Y sign` (`--signer ssh-keygen`, for a hardware key), or read from `<folder>/<plan id>.plan.sig` (`--signatures`). Then it sends `{"op":"fix_approve","plan_id","signature"}` for each plan in order and stops at the first plan that does not end `applied`. [docs/agents.md](../agents.md) gives the output and the refusals. `fix reverse <plan>` sends `{"op":"fix_reverse","plan_id"}`. `fix approve`, `fix export` and `fix reverse` are for a person in the approvers group. The read timeouts are 570 seconds for `fix approve` (an executor request of at most 240 seconds for `apply`, the health checks' 20 and 10 seconds, and 240 for `confirm` or `reverse`, 510 in all, plus a minute) and 300 seconds for `fix reverse` (one executor request, plus a minute). An accepted response has a `fingerprint` and a string `plan_id`, `target` and `state`, and for `fix approve` `health`, an array of objects with a string `health`, a string or null `argument`, a bool `passed` and a string `reason` when `passed` is false. They print `plan: <id>`, `target: <name>`, `state: <plan state>` and, for `fix approve`, one line `health <type> [<argument>] passed` or `health <type> [<argument>] failed <reason>` for each health check that ran. Exit 0 only for state `applied` (`fix approve`) or `reversed` (`fix reverse`). Any other state exits 1 with `<command>: plan <id> ended <state>` on standard error. `record_failed` with `plan_id` and `state` prints `plan:` and `state:`, then the refusal, exit 1.
    *   `stop` sends `{"op":"stop"}` and `resume`, for a person in the approvers group, sends `{"op":"resume"}`, each with a read timeout of 60 seconds for one record write. An accepted response has a `fingerprint` and a bool `stopped`. They print `gateway: stopped` or `gateway: running` from `stopped`, exit 0. A refusal, `not_allowed` for an operator's `resume` included, exits 1.
    *   `retest [--socket <path>]` sends `{"op":"retest"}` through the exchange of `check`, with its limits: a write timeout of 60 seconds, a read timeout of 7260 seconds and a response line of at most 16 MiB. An accepted response has `lines` in the form of `check`, `skipped`, an array of strings, and `skipped_checks`, an array of objects with a string `target` and `check`. It prints the lines of `check`, then `skipped: <name>` for each skipped target, `skipped check: <target> <check id>` for each entry of `skipped_checks`, and the fingerprint. A refusal prints `retest refused: <reason>`. With `--json`, the output is the gateway's response with any missing `error`, `detail` and `fingerprint` set to null. Exit 0 when every entry is `clean`, also with no entry, else 1, so the unit of the timer fails (CUJ 5). An open human-only finding gives exit 1 at every run until a person fixes it.
*   `crates/cli/src/commands/uninstall.rs` (Create): `uninstall [--root <dir>]`. It runs as root on the tool's machine. `--root`, default `/`, goes before every path and to `userdel --root` and `groupdel --root`, for tests only, since `systemctl` and `chown` still act on the live host. With `--root /` and an effective user that is not root, it refuses with `not_root` and changes nothing. It first reads the scope file and the record when they exist: the target names and each `placed` line with no later `removed` line of the same `target` and `corr`. A record or a scope file that cannot be read is named in the output and does not stop the run. Then `systemctl disable --now` each of `seawall-retest.timer`, `seawall-gatewayd.service` and `seawall-executord.service` whose unit file exists, and `systemctl stop seawall-retest.service` when its unit file exists, so no process of `seawall-retest` stays for `userdel`. Then it removes, when they exist: the four unit files and `systemctl daemon-reload`, `/etc/seawall/`, `/var/lib/seawall/keys/`, `/etc/sysusers.d/seawall.conf`, the users `seawall-retest`, `seawall-exec` and `seawall-gw` (`userdel`), the groups of those names that `/etc/group` still lists and the groups `seawall-operators` and `seawall-approvers` (`groupdel`), then `/usr/local/bin/seawall-gatewayd`, `seawall-executord` and `seawall` last. A user or group exists when `/etc/passwd` or `/etc/group` under the root names it. It keeps `/var/lib/seawall/record/` (CUJ 6). Before the `userdel` and `groupdel` calls, while one of the tool's users or groups still exists, it gives the folder to root with `chown -R 0:0`, so a user or group that later gets a freed id cannot read it. Output: `removed <path>`, `removed user <name>` or `removed group <name>` for each item in order, or `nothing to remove`, then `kept <record folder>` with ` owner root` on a run that ran the chown, the `placed` lines, the target names and the target commands: `systemctl stop 'seawall-reverse-*.timer'`, `userdel -r seawall-read`, `userdel -r seawall-write`, `rm -f /usr/local/sbin/seawall-helper /etc/sudoers.d/seawall` and `rm -rf /var/lib/seawall-target`. JSON: `removed`, `kept` (`{"path","owner_root"}`), `placed`, `targets`, `target_commands`, `record_error` and `scope_error`. A failed command or removal stops the run with `uninstall_failed`, exit 1, after the lines of what it removed so far, the `placed` lines, the target names and the target commands, with the same JSON keys but `kept`. A second run goes on from there. The last line is the fingerprint of the record, or `fingerprint: unknown`.
*   `crates/cli/tests/cli_tests.rs` (Create): runs `seawall` in a temporary folder against a record written with the evidence crate and a fake gateway socket: the files, modes and owners of `init`, a second `init`, an unknown user, the rollback and a broken record. The `scope check` responses of the gateway, no gateway and a bad response. A whole, broken, missing and empty record for `evidence verify`, the copy and its refusals for `evidence export`, and `evidence anchor` checked with `scripts/verify_chain.py --anchor`. Checks: the `check` responses of the gateway with all lines clean, a finding and a gate entry, `--target`, a refusal, no gateway, a bad response and a response over 1 MiB. `status` on a record from the evidence crate where a later run changes a state, with lines that do not count, all clean, empty, broken and missing, each in text and `--json`. Fixes: against the fake gateway, with the request line that it got, `fix plan` with a guard delay, with an argument and no guard delay, `not_a_finding`, `not_reversible` with and without `detail` and with `--json`, the refusals `stopped` and `target_busy`, no gateway and a bad response. `fix approve` `applied`, `reversed` after a failed health check, `unknown`, the refusals `not_allowed`, `stopped` and `plan_expired`, and `record_failed` with `plan_id` and `state`. `fix reverse` `reversed`, `reverse_failed` and the refusals `not_allowed` and `plan_not_applied`. `stop` and its `record_failed`, `resume` and its `not_allowed`. `retest` all clean, a finding, only a human-only finding, `skipped` and `skipped_checks`, a refusal, no gateway and a bad response, and `status` with a `retest` line that changes a state. `uninstall --root <temporary folder>` with every item laid out, a fake `etc/passwd` and `etc/group`, and stubs of `systemctl`, `chown`, `userdel` and `groupdel` first on `PATH` that log their arguments: the removed items and their order, the logged commands, the kept record given to root, the `placed` lines, the target commands, and a second run that removes nothing and runs no command. Also a group that `userdel` left, a stub that fails and a second run that goes on, a missing scope file and record, and a record and scope file that cannot be read.

#### 8. `packaging/`

*   Programs: `seawall` and `seawall-gatewayd`, built with `cargo build --release --locked`, go to `/usr/local/bin/` (root, 0755). `seawall-executord` goes there too. `seawall-helper` goes on the targets only.
*   `packaging/seawall-gatewayd.service` (Create): installed in `/etc/systemd/system/`. It runs the gateway as user `seawall-gw` and group `seawall-operators`, with `UMask=0027`. `StateDirectory=seawall/record` with mode 0750 makes the record folder `/var/lib/seawall/record`, owner `seawall-gw` and group `seawall-operators`, so the record files are 0640 and members of `seawall-operators` can run the evidence commands. `RuntimeDirectory=seawall` (0755) holds `/run/seawall/gateway.sock`. The gateway takes the installation identifier as a value, so `ExecStart=` reads `/etc/seawall/installation` in `/bin/sh` and fails on a missing or empty file, and `AssertPathExists=` names the missing file. The unit starts after `network-online.target`, restarts on failure and carries systemd hardening that keeps SSH and the Unix socket working.
*   `packaging/seawall-executord.service` (Create): runs the executor as user and group `seawall-exec`, with `UMask=0077`. Two units cannot share one `RuntimeDirectory=`, so its socket is `/run/seawall-executor/executor.sock`, in `RuntimeDirectory=seawall-executor` (0755). Its arguments are `--socket /run/seawall-executor/executor.sock`, `--write-key /var/lib/seawall/keys/exec/write`, `--scope /etc/seawall/scope.toml` and `--gateway-user seawall-gw`. docs/install.md installs and enables it, since the fix flow calls the executor.
*   `packaging/seawall-retest.service` and `packaging/seawall-retest.timer` (Create): the service is `Type=oneshot`, `User=seawall-retest`, `ExecStart=/usr/local/bin/seawall retest`, `TimeoutStartSec=7320` (the read timeout of `seawall retest` plus a minute), `After=seawall-gatewayd.service`, with the hardening of the gateway unit that applies to a client of a Unix socket. The timer is `OnCalendar=daily`, `RandomizedDelaySec=1h` and `Persistent=true`. "Re-test" gives what the run does.
*   `packaging/sysusers.conf` (Create): installed as `/etc/sysusers.d/seawall.conf` for `systemd-sysusers`. The three service users `seawall-gw`, `seawall-exec` and `seawall-retest`, each with a group of its own name, home `/var/lib/seawall`, shell `/usr/sbin/nologin` and no password, the two role groups `seawall-operators` and `seawall-approvers`, and `m seawall-retest seawall-operators`, so the gateway gives the re-test the operator role. The gateway reads roles from the user database, not from the groups of the process.
*   `packaging/approvers` and `packaging/approvers-revoked` (Create): installed as `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` (root, 0644), with comments only. The approver keys of the tool's machine and the revoked keys, which the gateway reads at each `fix_approve` (`--approvers`, `--approvers-revoked`).
*   `packaging/config.toml` (Create): installed as `/etc/seawall/config.toml` (root, 0644): `guard_delay_seconds = 300`, `plan_expiry_seconds = 86400` (24 hours), `record_dir = "/var/lib/seawall/record"` and `record_file_bytes = 16777216` (16 MiB, the gateway's `RECORD_FILE_BYTES`). The gateway reads the guard delay and the plan expiry at each `fix_plan` (`--config`), and allows and ignores the two record keys: it takes its record folder from `--record` and its file size from its constant.
*   `scripts/tests/test_packaging.sh` (Create): checks that the values of `config.toml`, the units, `sysusers.conf`, the gateway's `RECORD_FILE_BYTES` and the command line's default socket agree. It also checks that the retest service runs `/usr/local/bin/seawall retest` as `seawall-retest`, that `sysusers.conf` has the user and its `m` line for `seawall-operators`, that `TimeoutStartSec` is above the read timeout of `retest`, and that the timer names the service.
*   `docs/install.md` (Create): the install steps on the tool's machine and the layout: programs, `/etc/seawall/` for configuration, the installation identifier and the scope file `scope.toml` (root, 0644), `/var/lib/seawall/record/`, `/var/lib/seawall/keys/gw/` and `/var/lib/seawall/keys/exec/`, and the runtime folders `/run/seawall/` and `/run/seawall-executor/`.

#### 9. `range/`

*   `range/up.sh` and `range/down.sh` (Create): start and stop the range machines.
*   `range/provision.sh` (Create): provisions a range machine from inside, at its first boot.
*   `range/machines.toml` (Create): four machines, two per distribution: one with all planted weaknesses, one with none. Each planted machine has a loopback `address` of its own ("Test range").
*   `range/scope.toml` (Create): the test scope file.
*   `range/README.md` (Create): what is planted where.
*   `range/test-inspect.sh` (Create): the check range test. It checks, on a running range, `finding` and `clean` for each check file, `check_failed` for a failing helper command, the refusal of a wrong host key and of a wrong helper checksum, and `scripts/verify_chain.py` on an export of the record.
*   `range/test-fixes.sh` (Create): the fix range test. It checks, on a running range and for each reversible check file, that the fix closes the finding, the reverse restores the fact, and a failed health check reverses the step. The two reachability-affecting steps, applied with a guard delay and never confirmed, are reversed by the target itself. The helper refuses each case of the refused-input list that SSH can carry. It ends with `scripts/verify_chain.py` on an export of the record, and copies the export to a folder that the `integration` workflow uploads.

#### 10. `docs/`

*   `docs/threat-model.md` (Create).
*   `docs/dependencies.md` (Create).
*   `docs/agents.md` (Create): how an agent runs Seawall for a person. Every command of `seawall` with its arguments, output and exit codes, the gateway socket protocol with its fields and refusal reasons, what an agent leaves to a person, and how it checks its own work with the record and `scripts/verify_chain.py`. It covers the code on `main` and grows with each feature.
*   `docs/runs/fixes/` (Create): the record of one CI run of `range/test-fixes.sh`, accepted by `scripts/verify_chain.py`, with a README that names the run and its commits.

### Verification Plan

*   **Build**: no step of its own. `cargo clippy --workspace --all-targets --locked` and `cargo test --workspace --locked` in `scripts/check.sh` build the code.
*   **Unit tests**: `cargo test --workspace`.
*   **Lint**: `cargo fmt --check`. `cargo clippy --workspace --all-targets -- -D warnings`. `cargo deny check`.
*   **Helper**: the tests of `crates/helper` run every case of the refused-input list with its exact words on the build machine, in the `test` step of `scripts/check.sh`, and `helper/tests/refused_input.sh --list` prints the same cases. That includes the cases that SSH cannot carry: no words, an empty word and a blank inside a word. The `helper-build` step of `scripts/check.sh` builds both binaries and compares them with `helper/SHA256SUMS`.
*   **Range tests**: scripted runs against `range/`, which need a machine with hardware virtualisation: in CI a GitHub-hosted Linux runner, and otherwise the SSH range on the owner's first node, as "Test range" says. On the range, the helper's four modes work on both distributions.
    *   The check range test, `range/test-inspect.sh`, checks that each of the four check files reports `finding` for its planted weakness and `clean` on a machine without it. A helper command that fails is reported as `check_failed`. A target with a wrong host key or a wrong helper checksum is refused. It ends with `scripts/verify_chain.py` on an export of the record.
    *   The fix range test, `range/test-fixes.sh`, checks, for each of the three reversible check files, that the fix closes the finding, that the reverse restores the fact to its prior value, and that a failed health check triggers the reverse. For the two reachability-affecting steps, applied with a guard delay and never confirmed, the target reverses the step by itself when the tool is disconnected. It sends each case of the refused-input list that SSH can carry to both distributions, and the helper refuses each. It ends with `scripts/verify_chain.py` on an export of the record, and copies the export to a folder that the `integration` workflow uploads. The record of one CI run is in `docs/runs/fixes/`.
    *   `scripts/verify_chain.py` accepts the exported record of each run and rejects a copy with one edited line.
*   **Journeys**: CUJ 1 to CUJ 6 as scripted runs on the range.
