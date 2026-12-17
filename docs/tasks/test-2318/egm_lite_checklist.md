# Checklist: M0-F Helper script: inspect mode and the install steps

Macro task: 01a283af-7d25-75be-b617-0c2a5385490c
Task id: test-2318
Branch: task/test-2318
Review baseline: e30ef4944adc199b884a0846dbd003abb95207d5
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "What the tool places on a target", "The helper", "Closed lists", "Questions that M0 answers" and "Target Files to Create/Modify", "2. `helper/` (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 6, shellcheck on `helper/seawall-helper`), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 19 (Security fixes), rule 20 (Newest versions)

## Goal

Write the read-only `inspect` mode of the helper, the permission rule and the operator's install steps. Each fact of the closed list prints one documented value on Debian 13 and on Ubuntu 24.04, and inspect changes nothing on the machine. The command behind each fact on each distribution is recorded below for `docs/m0-answers.md`.

## Dependency

M0-A (TEST-2313) merged to `main` as e30ef49, the review baseline. The branch starts there.

## Change targets

- [ ] `helper/seawall-helper` (create): one POSIX `sh` script, `#!/bin/sh`, `set -eu`, a fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`. It writes no file, creates no temporary file and starts no long-running process. Modes:
    - `inspect <fact> [<argument>]`: the facts below. Every argument is checked before any command runs. A wrong argument count, an unknown fact or an argument that fails its rule is refused: a one-line reason on stderr, exit 64.
    - `apply`, `confirm`, `reverse`: refused with "mode not implemented", exit 64, until the task that writes them.
    - Any other mode, or no mode: refused, exit 64.
    - A fact that cannot be read (a command fails, or its output has an unexpected form): a one-line reason on stderr, exit 1. It never prints a guessed value. Each fact command is wrapped so that any failure, including one inside a command substitution under `set -eu`, gives that reason and exit 1, never the command's own exit status.
    - Fact values, one line on stdout, exit 0:
        - `ssh_password_login`: `enabled` or `disabled`, from the `passwordauthentication` line of `sshd -T`, which prints the global settings only. `enabled` when the global value is `yes`, or when a `Match` block in `/etc/ssh/sshd_config` or a file that its `Include` lines name sets `PasswordAuthentication yes` (keywords matched without regard to case). The parser accepts the `Keyword value` and `Keyword=value` forms and a quoted value, and exits 1 on a line it cannot split. Exit 1 when the helper cannot follow the configuration, such as an `Include` inside a `Match` block or an `Include` file it cannot read. [⚠️ UNVERIFIED] `sshd -T` runs as root without writing anything on both distributions, including Ubuntu 24.04 with socket-activated `ssh`, where `/run/sshd` exists only while `ssh` runs. If it needs that directory, the fact exits 1 rather than create it.
        - `account_state <name>`: `absent`, `locked` or `unlocked`. `getent passwd <name>` finds no entry: `absent`. Otherwise the second field of `passwd -S <name>`: `L` is `locked`, `P` and `NP` are `unlocked`. The name matches `^[a-z_][a-z0-9_-]{0,31}$`. [⚠️ UNVERIFIED] the `passwd -S` output form on both distributions.
        - `listening <port>`: `not-listening`, `local-only`, or `non-local firewall=allowed`, `non-local firewall=restricted` or `non-local firewall=blocked`. TCP only, from `ss -Hltn`. A local address can carry an interface suffix (`127.0.0.53%lo:53`, `[fe80::1]%eth0:22`, `0.0.0.0%lo:80`): the helper strips the `%<interface>` part before the loopback test. Any other form it does not recognise exits 1. A port with only loopback local addresses (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`) is `local-only`. Any other address, wildcard included, is `non-local`. An IPv4 address serves the IPv4 family, an IPv6 address the IPv6 family, and `*` and `[::]` both. The port is a decimal from 1 to 65535 with no leading zero.
        - The firewall part comes from `nft list ruleset`. Only accept rules in base chains with `hook input` and in the chains that they reach by `jump` or `goto` count. An accept rule that the parser cannot fully classify counts as matching the port. A rule does not match only when its `tcp dport` is an `==` match on a port, a literal set or a range that does not hold the port, or when it is limited to `iif "lo"` or `iifname "lo"`, to a `ct state` set within `established,related`, or to ICMP. A rule also does not match when it is limited to a protocol other than TCP: a `udp`, `udplite`, `sctp` or `dccp` header match (`udp dport`, `udp sport` and so on), or a `meta l4proto`, `ip protocol` or `ip6 nexthdr` `==` match on a value or literal set that does not hold `tcp`. `!=`, `th dport`, other `meta l4proto` matches, named sets and verdict maps (`vmap`) count as matching. A rule in a chain reached by `jump` or `goto` carries the matches of every rule on its jump path: it does not match the port when any rule on the path does not match it by the rules above, and it carries a source-address match when any rule on the path does. A chain reached by more than one path matches when any path matches. For each family that the listener serves, the family is `blocked` when a chain with `hook input` of that family (`ip` or `inet` for IPv4, `ip6` or `inet` for IPv6) has `policy drop` and no counted rule matches. It is `restricted` under such a chain when every counted rule that matches carries a source-address match (`ip saddr` or `ip6 saddr`). The fact is `blocked` when every served family is `blocked`, `restricted` when every served family is `blocked` or `restricted` and at least one is `restricted`, and `allowed` otherwise. When unsure, the helper reports `allowed`, so that a check reports a finding rather than miss one. [⚠️ UNVERIFIED] Ubuntu 24.04 with `ufw` enabled shows its rules through `nft list ruleset` (iptables-nft backend), and this rule reads them right, including the stock UDP accepts of `before.rules` and `before6.rules` (DHCP, mDNS, UPnP, DHCPv6) as `udp ... accept`.
        - `package_version <name>`: the version from `dpkg-query -W -f='${db:Status-Status} ${Version}\n' <name>`, from the lines whose status is `installed`, else `not-installed`. When the installed lines (for example `libc6:amd64` and `libc6:i386`) give different versions, exit 1. The "no packages found" exit 1 of `dpkg-query` gives `not-installed`. Any other failure exits 1. The name matches `^[a-z0-9][a-z0-9+.-]+$`.
        - `helper_checksum`: the 64 hex digits of `sha256sum /usr/local/sbin/seawall-helper`.
        - `pending`: the plan ids, one per line, sorted and unique (`sort -u`), or `none`. A plan id is the name of a directory under `/var/lib/seawall-target/`, or the `<plan id>` of a systemd timer `seawall-reverse-<plan id>.timer`, from the first field of `systemctl list-units --all --plain --no-legend --type=timer 'seawall-reverse-*.timer'`. A missing directory counts as no saved state. Only names that match `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$` count, so an id never starts with `-`. [⏳ ACK] the timer name and the plan id form are fixed here. The task that writes `apply` uses them, and the design states them (target below).
- [ ] `helper/sudoers.d/seawall` (create): the permission rule of the design. `seawall-read ALL=(root) NOPASSWD: /usr/local/sbin/seawall-helper inspect *` and `seawall-write ALL=(root) NOPASSWD:` the helper with `apply *`, `confirm *` and `reverse *`. The helper checks every argument, so the wildcards give no more than the helper allows. The write modes are refused by the helper until their task. Checked with `visudo -cf` on both distributions.
- [ ] `helper/install.md` (create): the operator's steps on each target, with their own administrator access: create the two system accounts with a home and `/bin/sh` as the login shell, which runs the forced command, install the helper as `root:root` mode 0755 at `/usr/local/sbin/seawall-helper`, install the rule as `root:root` mode 0440 at `/etc/sudoers.d/seawall` after `visudo -cf`, install the tool's two public keys (read key for `seawall-read`, write key for `seawall-write`) in `authorized_keys`, with the owners and modes that `StrictModes` needs: `~/.ssh` 0700 and `authorized_keys` 0600, both owned by the account, and the home not group- or world-writable, with the options `restrict,command="set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND"`, so that a key runs only the helper, with the words of the client's command split on blanks and globbing off, and sudo allows only the modes of that account. Check the install with `sudo -u seawall-read sudo -n /usr/local/sbin/seawall-helper inspect helper_checksum`. It names the packages the helper and the install need (`openssh-server`, `iproute2`, `nftables`, `passwd`, `dpkg`, `sudo`, `systemd`, `coreutils`, `libc-bin`), says that a Debian 13 install with a root password has no `sudo` until the operator installs it, and lists the fact values. [⚠️ UNVERIFIED] `nftables` is installed by default on Debian 13 and on Ubuntu 24.04 server. If not, install.md adds it as a step.
- [ ] [seawall.md](../../designs/seawall.md) "Closed lists" and "The helper" (modify, rule 18): the exact value strings of each fact, `non-local firewall=restricted` included, the exit codes 0, 1 and 64, and the `pending` plan id form and timer name. "The helper" says that the account-list and not-root rules of "Parameter rules" apply to the step parameters of `apply`, and that `inspect` checks the name pattern only.
- [ ] Section "Fact commands for docs/m0-answers.md" of this checklist (fill during exec): the command behind each fact on Debian 13 and on Ubuntu 24.04, as run, and any difference between them.
- [ ] Run `shellcheck helper/seawall-helper`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

Docker runs on the build machine. The test containers are throwaway and nothing about them is committed.

*   Start one container each from `debian:13` and `ubuntu:24.04`, with systemd as PID 1 and `NET_ADMIN`, and install `openssh-server`, `iproute2`, `nftables`, `sudo` and `ufw` (Ubuntu). Install the helper and the rule as `helper/install.md` says, and create both accounts.
*   On each, run every fact over SSH from the build machine with the installed read key, as `seawall-read`, and get each documented value at least once. The SSH connection also starts `ssh.service` on Ubuntu 24.04 (socket activation) and checks the `authorized_keys` step:
    *   `ssh_password_login`: `enabled`, then `disabled` after `PasswordAuthentication no` in `sshd_config`, then `enabled` again after `Match User alice` with `PasswordAuthentication yes` under the global `no`.
    *   `account_state`: `absent` (`nosuchuser`), `unlocked` (a user with a password), `locked` (after `usermod -L`).
    *   `listening`: `not-listening` (a free port), `local-only` (a listener on `127.0.0.1`), `non-local firewall=allowed` (`22` with no rules), `non-local firewall=blocked` (`8080` under an input chain with `policy drop` that accepts only `22`), `non-local firewall=restricted` (`22` accepted only from `ip saddr 10.0.0.0/8` under `policy drop`). `allowed` for `8080` under a drop chain with `ct state new accept`, and for a `[::]:8080` listener under an `ip`-only drop chain. On Ubuntu also with `ufw enable` and `ufw allow 22/tcp`: the ruleset holds the stock DHCP and mDNS `udp` accepts, `22` gives `non-local firewall=allowed` and `8080` gives `non-local firewall=blocked`. Then with `ufw limit 22/tcp` instead: `8080` gives `non-local firewall=blocked`.
    *   `package_version`: `openssh-server` gives its version, `nosuchpackage` gives `not-installed`.
    *   `helper_checksum`: equals `shasum -a 256 helper/seawall-helper` on the build machine.
    *   `pending`: `none`, then the ids after `mkdir /var/lib/seawall-target/p1` and a transient timer `seawall-reverse-p2.timer`.
*   A fact that cannot be read exits 1: `listening 22` with `nft` moved away.
*   Refused input, run with `sudo -n`. `inspect` with no fact does not match the rule `inspect *`, so sudo refuses it (exit 1, no password prompt). The other cases reach the helper and get exit 64 with nothing run: no mode, an unknown mode, `apply`, an unknown fact, a missing or extra argument, port `0`, `65536`, `022`, `1a`, a name with `;`, `$(id)`, a space or a leading `-`.
*   `seawall-read` cannot run `sudo -n /usr/local/sbin/seawall-helper apply x` nor any other command through `sudo` (`sudo -l` lists only the rule).
*   Over SSH with the read key, `ssh ... id` is refused, and `ssh ... 'inspect pending; id'` reaches no shell.
*   Inspect changes nothing: `docker diff` of each container is the same before and after the whole fact run, apart from the paths that `sudo` and the journal write (`/var/log`, `/run/sudo`, `/var/lib/sudo`), which the run lists. Known limit: `docker diff` sees the file system only. `nft list ruleset` can autoload `nf_tables`, and `ss` can autoload `inet_diag` and `tcp_diag`, on a host where they are not loaded. The container test cannot observe that, and the fact commands section records it for `docs/m0-answers.md`.
*   `shellcheck helper/seawall-helper` passes, and the script runs under `dash` (Debian and Ubuntu `/bin/sh`).

## Pre-review exclusions

*   `helper/tests/refused_input.sh` and the `apply`, `confirm` and `reverse` modes are other tasks of M0. This task's refused-input cases are run by hand above.
*   `docs/m0-answers.md` is not in this task's file list. The fact commands go into this checklist for the task that writes it.
*   `/var/lib/seawall-target/` is created by the `apply` mode, not by install.md.
*   The `debian:13` and `ubuntu:24.04` images are test inputs, not pinned in the repository, so rule 20 does not apply. The distributions are a design decision (rule 20).
*   UDP listeners are out of the `listening` fact: the design's health check is `tcp_connect`.
*   `ssh_password_login` reads `PasswordAuthentication` only. Keyboard-interactive login (`KbdInteractiveAuthentication yes` with PAM) is out of the closed list.
*   `account_state` reads the password lock only. Account expiry and the login shell are out of the closed list.

Spec review: required

## Handoff

*   Step done: triage of spec review round 2, the last round (2 P1, 2 P2, 3 P3, all fixed in this checklist), "Final verdict: known risks".
*   Head: the commit "docs: triage of spec review round 2 of TEST-2318".
*   Next step: exec of the change targets.
*   Files to read: this checklist (Change targets, Test plan, Known risks).

## Known risks

*   Spec review round 2 [1] and [2] (P1, `listening` firewall part): the rules for protocols other than TCP and for the matches carried along a jump path were fixed in this checklist after the last spec round (rule 14) and had no further spec review. The diff review checks them against the code and the ufw test steps.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
