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
    - A fact that cannot be read (a command fails, or its output has an unexpected form): a one-line reason on stderr, exit 1. It never prints a guessed value.
    - Fact values, one line on stdout, exit 0:
        - `ssh_password_login`: `enabled` or `disabled`, from the `passwordauthentication` line of `sshd -T`. [⚠️ UNVERIFIED] `sshd -T` runs as root without writing anything on both distributions, including Ubuntu 24.04 with socket-activated `ssh`, where `/run/sshd` exists only while `ssh` runs. If it needs that directory, the fact exits 1 rather than create it.
        - `account_state <name>`: `absent`, `locked` or `unlocked`. `getent passwd <name>` finds no entry: `absent`. Otherwise the second field of `passwd -S <name>`: `L` is `locked`, `P` and `NP` are `unlocked`. The name matches `^[a-z_][a-z0-9_-]{0,31}$`. [⚠️ UNVERIFIED] the `passwd -S` output form on both distributions.
        - `listening <port>`: `not-listening`, `local-only`, or `non-local firewall=allowed` or `non-local firewall=blocked`. TCP only, from `ss -Hltn`. A port with only loopback local addresses (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`) is `local-only`. Any other address, wildcard included, is `non-local`. The port is a decimal from 1 to 65535 with no leading zero.
        - The firewall part comes from `nft list ruleset`. It is `blocked` only when a chain with `hook input` has `policy drop` and no `accept` rule in the ruleset can match the port: an accept rule matches when its `tcp dport` names the port, a set or a range that holds it, or when it has no `dport` match and is not limited to `iif "lo"`, `ct state` or ICMP. Otherwise it is `allowed`. When unsure, the helper reports `allowed`, so that a check reports a finding rather than miss one. [⚠️ UNVERIFIED] Ubuntu 24.04 with `ufw` enabled shows its rules through `nft list ruleset` (iptables-nft backend), and this rule reads them right.
        - `package_version <name>`: the version from `dpkg-query -W -f='${Version}' <name>` when its status is installed, else `not-installed`. The name matches `^[a-z0-9][a-z0-9+.-]+$`.
        - `helper_checksum`: the 64 hex digits of `sha256sum /usr/local/sbin/seawall-helper`.
        - `pending`: the plan ids, one per line in sorted order, or `none`. A plan id is the name of a directory under `/var/lib/seawall-target/`, or the `<plan id>` of a systemd timer `seawall-reverse-<plan id>.timer` from `systemctl list-timers --all --plain --no-legend`. A missing directory counts as no saved state. Only names that match `^[A-Za-z0-9_-]{1,64}$` count. [⏳ ACK] the timer name and the plan id form are fixed here. The task that writes `apply` uses them, and the design states them (target below).
- [ ] `helper/sudoers.d/seawall` (create): the permission rule of the design. `seawall-read ALL=(root) NOPASSWD: /usr/local/sbin/seawall-helper inspect *` and `seawall-write ALL=(root) NOPASSWD:` the helper with `apply *`, `confirm *` and `reverse *`. The helper checks every argument, so the wildcards give no more than the helper allows. The write modes are refused by the helper until their task. Checked with `visudo -cf` on both distributions.
- [ ] `helper/install.md` (create): the operator's steps on each target, with their own administrator access: create the two system accounts with a home and a shell for SSH, install the helper as `root:root` mode 0755 at `/usr/local/sbin/seawall-helper`, install the rule as `root:root` mode 0440 at `/etc/sudoers.d/seawall` after `visudo -cf`, install the tool's two public keys (read key for `seawall-read`, write key for `seawall-write`) in `authorized_keys` with the `restrict` option, and check the install with `sudo -u seawall-read sudo /usr/local/sbin/seawall-helper inspect helper_checksum`. It names the packages the facts need (`openssh-server`, `iproute2`, `nftables`, `passwd`, `dpkg`) and lists the fact values. [⚠️ UNVERIFIED] `nftables` is installed by default on Debian 13 and on Ubuntu 24.04 server. If not, install.md adds it as a step.
- [ ] [seawall.md](../../designs/seawall.md) "Closed lists" and "The helper" (modify, rule 18): the exact value strings of each fact, the exit codes 0, 1 and 64, and the `pending` plan id form and timer name.
- [ ] Section "Fact commands for docs/m0-answers.md" of this checklist (fill during exec): the command behind each fact on Debian 13 and on Ubuntu 24.04, as run, and any difference between them.
- [ ] Run `shellcheck helper/seawall-helper`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

Docker runs on the build machine. The test containers are throwaway and nothing about them is committed.

*   Start one container each from `debian:13` and `ubuntu:24.04`, with systemd as PID 1 and `NET_ADMIN`, and install `openssh-server`, `iproute2`, `nftables`, `sudo` and `ufw` (Ubuntu). Install the helper and the rule as `helper/install.md` says, and create both accounts.
*   On each, as `seawall-read` through `sudo`, run every fact and get each documented value at least once:
    *   `ssh_password_login`: `enabled`, then `disabled` after `PasswordAuthentication no` in `sshd_config`.
    *   `account_state`: `absent` (`nosuchuser`), `unlocked` (a user with a password), `locked` (after `usermod -L`).
    *   `listening`: `not-listening` (a free port), `local-only` (a listener on `127.0.0.1`), `non-local firewall=allowed` (`22` with no rules), `non-local firewall=blocked` (`8080` under an input chain with `policy drop` that accepts only `22`). On Ubuntu also with `ufw enable` and `ufw allow 22/tcp`.
    *   `package_version`: `openssh-server` gives its version, `nosuchpackage` gives `not-installed`.
    *   `helper_checksum`: equals `shasum -a 256 helper/seawall-helper` on the build machine.
    *   `pending`: `none`, then the ids after `mkdir /var/lib/seawall-target/p1` and a transient timer `seawall-reverse-p2.timer`.
*   Refused input, exit 64 and nothing run: no mode, an unknown mode, `apply`, an unknown fact, a missing or extra argument, port `0`, `65536`, `022`, `1a`, a name with `;`, `$(id)`, a space or a leading `-`.
*   `seawall-read` cannot run `sudo /usr/local/sbin/seawall-helper apply x` nor any other command through `sudo` (`sudo -l` lists only the rule).
*   Inspect changes nothing: `docker diff` of each container is the same before and after the whole fact run, apart from the paths that `sudo` and the journal write (`/var/log`, `/run/sudo`, `/var/lib/sudo`), which the run lists.
*   `shellcheck helper/seawall-helper` passes, and the script runs under `dash` (Debian and Ubuntu `/bin/sh`).

## Pre-review exclusions

*   `helper/tests/refused_input.sh` and the `apply`, `confirm` and `reverse` modes are other tasks of M0. This task's refused-input cases are run by hand above.
*   `docs/m0-answers.md` is not in this task's file list. The fact commands go into this checklist for the task that writes it.
*   `/var/lib/seawall-target/` is created by the `apply` mode, not by install.md.
*   The `debian:13` and `ubuntu:24.04` images are test inputs, not pinned in the repository, so rule 20 does not apply. The distributions are a design decision (rule 20).
*   UDP listeners are out of the `listening` fact: the design's health check is `tcp_connect`.
*   `account_state` reads the password lock only. Account expiry and the login shell are out of the closed list.

Spec review: required

## Handoff

*   Step done: checklist.
*   Head: the commit "docs: checklist of TEST-2318".
*   Next step: spec review.
*   Files to read: this checklist.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
