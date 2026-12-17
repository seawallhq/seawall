# Checklist: M0-G Helper script: apply, confirm and reverse, with the lock-out guard

Macro task: 01a283af-7e31-7914-b9d2-c73a9112a862
Task id: test-2319
Branch: task/test-2319
Review baseline: 082b878d92f4730432f0af18a188c449019b3939
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 3: A fix that can cut the tool's access", "What the tool places on a target", "The helper", "Closed lists", "Risks and Mitigations", "Questions that M0 answers", "2. `helper/` (M0)" and "Verification Plan"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 6, shellcheck on `helper/seawall-helper`, and "Each milestone of the design adds its checks to `scripts/check.sh`"), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 19 (Security fixes), rule 20 (Newest versions)

## Goal

Write the three modes of the helper that change a target: `apply`, `confirm` and `reverse`. Each step type saves the prior state under the plan id, and `reverse` restores it. A guard delay schedules the reverse before the step, and `confirm` cancels it. `helper/tests/refused_input.sh` checks that the helper refuses every case of the refused-input list of the design. How the reverse is scheduled and cancelled is recorded below for `docs/m0-answers.md`.

## Dependency

M0-F (TEST-2318) merged to `main` as 082b878, the review baseline. The branch starts there.

## Change targets

- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify): replace the "mode not implemented" refusal with the three modes. The `inspect` mode and its facts do not change. The header comment names the four modes and the exit codes.
    - Command forms, each a fixed number of words:
        - `apply ssh_disable_password_login <plan id> [<guard delay>]`
        - `apply account_lock <name> <plan id> [<guard delay>]`
        - `apply firewall_restrict_port <port> <allowed addresses> <plan id> [<guard delay>]`
        - `confirm <plan id>` and `reverse <plan id>`
    - Input rules, all checked with shell built-ins before any command runs. A break of any rule is refused: one line on stderr, exit 64, nothing run.
        - The plan id matches `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$` (the existing `valid_plan_id`).
        - The guard delay is a number of seconds from 30 to 3600, a decimal with no leading zero.
        - The port follows the existing `valid_port`.
        - The account name follows `valid_account_name`, is not `root`, `seawall-read` or `seawall-write`, and is in the helper's closed account list: `admin`, `debian`, `guest`, `pi`, `test`, `ubuntu` and `user`. [⏳ ACK] The helper runs on the target and cannot read the check file, so the list lives in the helper, whose checksum the tool pins. The M1 check file `default-account-unlocked.toml` uses the same list. The design says so (target below).
        - The allowed addresses are one word: 1 to 16 entries separated by commas, with no empty entry. Each entry is an IPv4 or IPv6 address with an optional prefix length, in standard form. IPv4: four decimal octets from 0 to 255 with no leading zero, prefix 1 to 32. IPv6: lower-case hexadecimal groups of 1 to 4 digits with no leading zero, at most one `::`, eight groups without `::` and at most seven with it, no IPv4 tail, prefix 1 to 128. A prefix length of 0 is refused, because it allows every address. An entry with host bits set past its prefix, such as `10.0.0.1/8`, is refused, for both families.
        - Any other mode, step type, word count or character is refused. Shell metacharacters fail every rule above, because each rule lists the characters it allows.
    - Exit codes of the three modes: 0 the mode succeeded. 1 the mode failed and the target is as before: nothing changed, or the helper restored the saved state. 2 the mode failed and the target can be changed: the saved state stays for a later `reverse`. 64 the input was refused. One line on stderr gives the reason for 1, 2 and 64.
    - Lock: `apply`, `confirm` and `reverse` take an exclusive `flock` on `/var/lib/seawall-target/.lock` (`flock -w 60`), so that a reverse started by the timer and a `confirm` or a manual `reverse` never run at the same time. The lock name starts with `.`, so the `pending` fact does not count it. A wait longer than 60 seconds exits 1. `confirm` and `reverse` on a target with no `/var/lib/seawall-target` exit 1 with "no applied step for <plan id>" and create nothing. Only `apply` creates the directory.
    - Command stderr: the write modes send the stderr of the commands they run (`nft`, `sshd -t`, `usermod`, `passwd`, `systemd-run`, `systemctl`) to `/dev/null`, as `run_fact` does. The one reason line names the command that failed.
    - `apply`, in this order:
        1. Check the input (exit 64).
        2. Create `/var/lib/seawall-target` (mode 0700, `root:root`) when missing, and take the lock.
        3. Refuse a plan id that has a saved state or a loaded timer `seawall-reverse-<plan id>.timer` (exit 1, nothing changed).
        4. Check the precondition of the step type (exit 1, nothing changed): `account_lock` needs an account that `getent passwd` finds.
        5. Remove a stale `/var/lib/seawall-target/.<plan id>.new`, create it (mode 0700) and write the prior state into it: a file `step` with the step type and its parameters, then the files of the step type below. Then rename it to `/var/lib/seawall-target/<plan id>`. The temporary name starts with `.`, which `valid_plan_id` refuses and `pending` does not count, so a helper killed during this step leaves no partial saved state. A failed write removes the directory and exits 1.
        6. With a guard delay: schedule the reverse with `systemd-run --unit=seawall-reverse-<plan id> --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect /usr/local/sbin/seawall-helper reverse <plan id>`. This makes the transient units `seawall-reverse-<plan id>.timer` and `.service`. `RemainAfterElapse=no` unloads the timer once it has fired, and `--collect` unloads the service when it ends, also when it failed, so no unit of the plan stays loaded after the reverse. The journal keeps the output. A failure removes the saved state and exits 1, so a step without its guard never runs.
        7. Perform the step and check that it took effect. On failure, restore the prior state, stop the timer, remove the saved state and exit 1. When the restore also fails, keep the saved state and the timer, and exit 2.
    - `confirm <plan id>`: take the lock. With no saved state, exit 1 ("no applied step for <plan id>"): the reverse already ran, or the plan was never applied. Otherwise stop `seawall-reverse-<plan id>.timer` and `seawall-reverse-<plan id>.service` (`systemctl stop`). Stopping the service ends a reverse that the timer started and that waits for the lock. A unit that is no longer loaded counts as stopped, and a plan with no timer is confirmed too (exit 0). A failed `systemctl stop` exits 2 and keeps the saved state, because the timer can still reverse the step. The saved state stays, so that a later `reverse` can restore it.
    - `reverse <plan id>`: take the lock. With no saved state, exit 1. Check `step` against the input rules of `apply` (step type, word count, parameters) and, for `account_lock`, the letter in `status` (`L`, `P` or `NP`). A failed check exits 2 with one reason line and changes nothing. Otherwise stop the timer of the plan when it is loaded, also when the timer started this reverse (never its own service), restore the prior state of the step type in `step`, check that it took effect, then remove the saved state directory and exit 0. A failed restore keeps the saved state and exits 2. A reverse does not use the guard (design, "The helper"). When the timer runs it, the output goes to the journal of `seawall-reverse-<plan id>.service`.
    - Step types:
        - `ssh_disable_password_login`: the step writes `/etc/ssh/sshd_config.d/00-seawall.conf` (`root:root`, 0644) with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`. sshd uses the first value it reads, and the stock `sshd_config` of both distributions includes `sshd_config.d/*.conf` at its top, so the file wins over the later files, such as `50-cloud-init.conf`. Prior state: whether the file existed, and a copy of it made with `cp -p`, so that the owner and mode are kept. Then `sshd -t`, and the existing `ssh_password_login` fact logic must give `disabled`. A `Match` block that sets either keyword to `yes` keeps it `enabled`, so the step fails and is restored (exit 1). Then `systemctl try-reload-or-restart ssh.service`, which keeps open sessions and does nothing when socket activation has not started `ssh.service`. The reverse puts the copy back with `cp -p` or removes the file, runs `sshd -t` and reloads the same way. [⚠️ UNVERIFIED] the `Include` line at the top of the stock `sshd_config` on both distributions, and `try-reload-or-restart` with socket-activated `ssh` on Ubuntu 24.04. Checked in the test plan.
        - `account_lock <name>`: prior state: the status letter of `passwd -S <name>` (`L`, `P` or `NP`), in the file `status`. No password hash is copied. The step runs `usermod -L <name>` and checks that `passwd -S` gives `L`. The reverse: `L` changes nothing, `P` runs `usermod -U <name>`, `NP` runs `passwd -d <name>`, which gives back the empty field that `usermod -L` turned into `!`. Then it checks the letter. [⚠️ UNVERIFIED] `usermod -L` on an `NP` account gives `L`, and `passwd -d` then gives `NP`, on both distributions.
        - `firewall_restrict_port <port> <allowed addresses>`: the step adds the nftables table `inet seawall-<plan id>`, read from stdin with `nft -f -` (no temporary file), with one base chain `hook input priority -10` and `policy drop`, and these rules in order: `iif "lo" accept`, `ct state established,related accept`, `meta l4proto { 0-5, 7-255 } accept`, `tcp dport { 0-<port-1>, <port+1>-65535 } accept` (a single range at either end), and `tcp dport <port> ip saddr { <IPv4 entries> } accept` and `tcp dport <port> ip6 saddr { <IPv6 entries> } accept` for the families that have entries. nftables drops a packet that any base chain drops, so this chain drops only new TCP connections to the port from other addresses, and the other tables keep their own rules. The check that the step took effect: `nft list table inet seawall-<plan id>` succeeds, and when the port listens on a non-local address, `listening <port>` gives `non-local firewall=restricted`. For a port that does not listen, `apply` adds the table all the same, and the table check alone decides. [⚠️ UNVERIFIED] how `nft list ruleset` prints `meta l4proto { 0-5, 7-255 }` and the edge ranges of ports `1` and `65535` (`0-0`, `65535-65535` or a single range), on which the existing `nft_awk` relies to read the chain as `restricted`. The section for docs/m0-answers.md records the `nft list table` output on both distributions. Prior state: a file `table` that names the table. The table is in the running ruleset only: a reboot, or a `flush ruleset` that loads `/etc/nftables.conf`, removes it, and the re-test then finds the open port again. The reverse runs `nft delete table inet seawall-<plan id>` and treats a table that is already gone as restored. [⚠️ UNVERIFIED] nft accepts a quoted table name with `-` and a leading digit, and `ufw` (iptables-nft) on Ubuntu 24.04 leaves the table alone on `ufw reload`. Checked in the test plan.
- [x] `helper/tests/refused_input.sh` (create): a `bash` test that runs the helper (the path as an argument, by default `helper/seawall-helper` from the repository root) with `sh` for each refused case. Each case must exit 64, print nothing on stdout and one line on stderr. It prints one line per failed case and `refused_input: PASS <n> cases` or `refused_input: FAIL <n> of <m>` as its last line, with exit 0 or 1. It refuses to run as root unless `--on-target` is given, because a case that the helper wrongly accepts changes the machine. Every refused case reaches no command, so the test runs on the build machine (macOS or Linux) as a normal user, and on a target as root with `--on-target`. Cases, from the design's list ("2. `helper/` (M0)") and the input rules above:
    - No mode, an unknown mode, a mode in another case (`APPLY`).
    - An unknown step type, and a missing step type.
    - Ports `0`, `65536`, `022`, `1a`, `-1` and an empty word.
    - Malformed addresses: `10.0.0.256`, `10.0.0`, `010.0.0.1`, `10.0.0.1/33`, `10.0.0.0/0`, `10.0.0.1/8`, `::/0`, `2001:DB8::1`, `2001:db8:::1`, `2001:db8::1::2`, `1:2:3:4:5:6:7:8:9`, `::ffff:10.0.0.1`, `2001:db8::/129`, `2001:db8::1/64`, an empty entry (`10.0.0.1,`), 17 entries, and `any`.
    - Accounts not in the allowed list (`alice`), the seawall accounts (`seawall-read`, `seawall-write`), `root`, and a name that breaks the name pattern.
    - Plan ids: empty, `-p`, 65 characters, `a/b`, `..`.
    - Guard delays `0`, `29`, `3601`, `060`, `5m`.
    - Extra and missing arguments for each step type and for `confirm` and `reverse`.
    - Shell metacharacters in each parameter position: `;`, `|`, `&`, `$(id)`, a backtick, `*`, a space, a newline, a quote and a leading `-`.
    - The existing `inspect` refusals (an unknown fact, a wrong argument count, a bad port or name) stay refused.
- [x] [scripts/check.sh](../../../scripts/check.sh) (modify): a step `helper-tests` after `shell-tests` that runs `bash helper/tests/refused_input.sh` as the user that runs the checks. `scripts/check.sh` runs as a normal user: as root the step fails by design, because the test refuses to run as root without `--on-target`. This follows "Each milestone of the design adds its checks to `scripts/check.sh`". shellcheck already covers the new file through `'*.sh'`.
- [x] [helper/sudoers.d/seawall](../../../helper/sudoers.d/seawall) (modify): the comment drops "The helper refuses apply, confirm and reverse until the task that writes them". The rules do not change.
- [x] [helper/install.md](../../../helper/install.md) (modify, rule 18): drop the sentence that the helper refuses the write modes, and remove "a mode that is not written yet" from the 64 bullet of the exit-code list. Add the exit codes 0, 1, 2 and 64 of `apply`, `confirm` and `reverse`, as the helper/seawall-helper item defines them. Add `util-linux` (`flock`) to the package list, the step types and their parameters, the saved state directory and the lock file, the transient timers, and how the operator lists and reverses a plan by hand (`seawall-helper inspect pending` and `seawall-helper reverse <plan id>` as root).
- [x] [seawall.md](../../designs/seawall.md) "The helper", "Closed lists" and "What the tool places on a target" (modify, rule 18): the command form of each step type, the address and guard delay rules, the helper's closed account list in place of "the check file's list", the exit codes 1 and 2 of the write modes, the lock file, the order of `apply`, the `systemd-run` timer and its cancel, and that the firewall step changes the running ruleset only.
- [x] [AGENTS.md](../../../AGENTS.md) "Build and test" (modify, rule 18): the new `helper-tests` step in the list of `scripts/check.sh` steps.
- [x] Section "Step commands and the guard for docs/m0-answers.md" of this checklist (fill during exec): the commands behind each step type and its reverse on Debian 13 and on Ubuntu 24.04, as run, how the reverse is scheduled and cancelled, and any difference between the distributions.
- [x] Run `shellcheck helper/seawall-helper helper/tests/refused_input.sh scripts/check.sh`, `bash helper/tests/refused_input.sh`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

Docker runs on the build machine. The test containers are throwaway and nothing about them is committed.

*   `bash helper/tests/refused_input.sh` passes on the build machine as a normal user, and with `--on-target` as root in each container. The script runs under `dash`.
*   Start one container each from `debian:13` and `ubuntu:24.04` with systemd as PID 1 and `NET_ADMIN`. Install the helper, the rule and both accounts as `helper/install.md` says, and `ufw` on Ubuntu. Run every mode over SSH as `seawall-write` with the write key, as the executor does.
*   Each step type, with no guard: `inspect` gives the finding value, `apply` exits 0 and `pending` lists the plan id, `inspect` gives the fixed value, `reverse` exits 0, `inspect` gives the first value again, `pending` gives `none`, and the saved file is byte for byte the same as before, with the same owner and mode:
    *   `ssh_disable_password_login`: `enabled` to `disabled` and back, with no `00-seawall.conf` before, and again with an existing one. A `Match User alice` block with `PasswordAuthentication yes` makes `apply` exit 1 with the configuration unchanged. An SSH session open during `apply` stays open.
    *   `account_lock`: a `P` account and an `NP` account go to `locked` and back to `P` and `NP`. An already locked account stays locked after the reverse. A listed but absent account exits 1.
    *   `firewall_restrict_port`: `1`, `22`, `8080` and `65535` under no other rules go from `non-local firewall=allowed` to `non-local firewall=restricted` and back. From an address in the list, a TCP connection to the port succeeds, and from another it times out. On Ubuntu with `ufw enable`, the same, and the table survives `ufw reload`. An IPv6-only list leaves IPv4 connections to the port dropped.
*   The guard: `apply` with a delay of 30 seconds and no `confirm`: `pending` lists the plan id at once, the timer fires, the state is back after it, `pending` gives `none`, and the journal of `seawall-reverse-<plan id>.service` holds the reverse, and `systemctl list-units --all 'seawall-reverse-*'` lists nothing. With `confirm` before the delay: the timer is gone, the step stays after the delay, and `pending` still lists the saved state until `reverse`. With `firewall_restrict_port 22` and an allowed list that leaves out the build machine: a new SSH connection from the build machine times out during the delay and succeeds after the reverse with no help, and the SSH session that was open before `apply` stays up.
*   A race: `confirm` started while the timer's reverse waits for the lock (a lock held by hand with `flock`) ends the waiting reverse, and the step stays.
*   Failures: `apply` for a plan id that has a saved state exits 1. `confirm` and `reverse` of an unknown plan id exit 1. `apply` with `systemd-run` moved away exits 1 and changes nothing. `apply firewall_restrict_port` with duplicate or overlapping entries (`10.0.0.1,10.0.0.1`, `10.0.0.0/8,10.1.0.0/16`) that `nft` refuses exits 1: no table, no timer and no saved state stay. `confirm` and `reverse` with no `/var/lib/seawall-target` exit 1 and create nothing. A saved `step` file edited to break the input rules makes `reverse` exit 2.
*   `seawall-read` cannot run `apply`, `confirm` or `reverse` through `sudo -n` (exit 1, sudo's refusal).
*   `shellcheck` passes for both files.

## Step commands and the guard for docs/m0-answers.md

Run on throwaway containers with systemd as PID 1: `debian:13` (systemd 257.13-1~deb13u1, nftables 1.1.3, OpenSSH from trixie) and `ubuntu:24.04` (24.04.5 LTS, systemd 255.4-1ubuntu8.19, nftables 1.0.9). The helper, the rule and both accounts were installed as `helper/install.md` says, and every mode ran over SSH as `seawall-write` from the other container. `/bin/sh` is `dash` on both. The commands and their results were the same on both distributions unless a line says otherwise.

*   `ssh_disable_password_login`: write `/etc/ssh/sshd_config.d/00-seawall.conf` (`root:root`, 0644), `sshd -t`, the `ssh_password_login` fact, `systemctl try-reload-or-restart ssh.service`. Reverse: `cp -p` of the saved copy or `rm -f`, `sshd -t`, the same reload. The stock `sshd_config` has `Include /etc/ssh/sshd_config.d/*.conf` on line 12 on both, before any other setting. After `apply`, a password login is offered `publickey` only, and after `reverse` `publickey,password` again. A saved file (mode 0600, an old mtime) came back byte for byte with the same owner, mode and mtime. A `Match User alice` block with `PasswordAuthentication yes` made `apply` exit 1 with the file removed again. Ubuntu 24.04 runs `ssh.socket` and `ssh.service` both active, and `try-reload-or-restart` reloaded it. An SSH session open during `apply` stayed open on both.
*   `account_lock`: `passwd -S <name>` for the letter, `usermod -L <name>`, then `passwd -S`. Reverse: nothing for `L`, `usermod -U` for `P`, `passwd -d` for `NP`. `usermod -L` on an `NP` account gives `L`, and `passwd -d` gives `NP` back, with an empty shadow field. A `P` account came back to the same hash. A locked account stayed locked after the reverse. `usermod` logs "unlock user ... password" to the journal, not to stderr.
*   `firewall_restrict_port`: `nft -f -` with the table on stdin, `nft list table inet seawall-<plan id>`, the `listening` fact. Reverse: `nft delete table inet seawall-<plan id>`, then `nft list tables`. nft takes the table name `seawall-<plan id>` unquoted, also for a plan id with a leading digit and 64 characters. `nft list table inet seawall-f8080` printed this on both, for `firewall_restrict_port 8080 172.17.0.4/32`:

    ```text
    table inet seawall-f8080 {
    	chain input {
    		type filter hook input priority filter - 10; policy drop;
    		iif "lo" accept
    		ct state established,related accept
    		meta l4proto { 0-5, 7-255 } accept
    		tcp dport { 0-8079, 8081-65535 } accept
    		tcp dport 8080 ip saddr 172.17.0.4 accept
    	}
    }
    ```

    nft prints a one-entry set without braces, port 1 as `tcp dport { 0, 2-65535 }` and port 65535 as `tcp dport 0-65534`. The `listening` fact read each of ports 1, 22, 8080 and 65535 as `non-local firewall=allowed` before, `non-local firewall=restricted` after `apply` and `allowed` after `reverse`. A connection from a listed address succeeded, and one from another address timed out. An IPv6-only list left IPv4 connections to the port dropped. nft accepts duplicate and overlapping entries and merges them: `10.0.0.1,10.0.0.1` printed as `{ 10.0.0.1 }` and `10.0.0.0/8,10.1.0.0/16` as `{ 10.0.0.0/8 }`, so `apply` exits 0 for them and not 1, as the test plan expected. The restriction is the same. On Ubuntu with `ufw enable` (tables `ip filter` and `ip6 filter` through iptables-nft), the step gave `restricted` and the table survived `ufw reload`.
*   The guard: `systemd-run --unit=seawall-reverse-<plan id> --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect /usr/local/sbin/seawall-helper reverse <plan id>`. While the timer waits, `systemctl list-units --all` shows `seawall-reverse-<plan id>.timer` active and the `.service` loaded and inactive. `RemainAfterElapse=no` unloads the timer once it fired, and `--collect` unloads the service when it ends, also when it failed: after the reverse, `systemctl list-units --all 'seawall-reverse-*'` lists nothing, and `journalctl -u seawall-reverse-<plan id>.service` keeps the run and the helper's reason line. With a 30-second delay and no `confirm`, the state was back after it and `pending` gave `none`. Cancel: `systemctl stop seawall-reverse-<plan id>.timer` and `.service`. `systemctl stop` of a unit that is not loaded exits non-zero, so the helper then reads `systemctl show -p LoadState --value` and counts `not-found` as stopped. With `confirm` before the delay, the units were gone and the step stayed until `reverse`. With `firewall_restrict_port 22` and a list without the build container, a new SSH connection timed out during the delay and succeeded after the reverse, and a session open before `apply` stayed up.
*   The lock: `flock -w 60` on `/var/lib/seawall-target/.lock`. The kernel gave the lock to the waiter that came first. A `confirm` that waited before the timer fired got the lock first and stopped the waiting reverse (the journal shows "Stopping seawall-reverse-<plan id>.service"), and the step stayed. A `confirm` that started after the timer's reverse began to wait got the lock second and exited 1 with "no applied step", because the reverse had run.
*   Known limits: a transient timer does not survive a reboot of the target, and a reverse that the timer starts and that waits more than 60 seconds for the lock exits 1 and is not retried. In both cases the saved state stays and `pending` lists the plan id.
*   Failures seen as specified: `apply` for a plan id with a saved state exits 1. `confirm` and `reverse` of an unknown plan id exit 1, and with no `/var/lib/seawall-target` they create nothing. `apply` with `systemd-run` moved away exits 1 and changes nothing. An edited `step` or `status` file makes `reverse` exit 2. `seawall-read` cannot run `apply` through `sudo -n` (exit 1, "a password is required").
*   `bash helper/tests/refused_input.sh --on-target /usr/local/sbin/seawall-helper` as root passed on both (313 cases under `dash`), and `bash helper/tests/refused_input.sh` as a normal user on macOS passes 324 cases (313 refused, 11 valid inputs that must pass the rules).

Changes beside the items above, found during exec:

*   `run_fact` and the new `read_fact` write each `case` pattern inside `$( )` as `(pattern)`. bash 3.2, the `sh` of macOS, cannot parse the other form there, and the test runs the helper with `sh` on the build machine. The facts do not change.
*   `apply firewall_restrict_port` refuses a plan id whose table `inet seawall-<plan id>` already exists (exit 1), so that the saved state never names a table that was there before.
*   `apply ssh_disable_password_login` refuses a `00-seawall.conf` that is a symbolic link or not a regular file (exit 1), because `cp -p` cannot save it as it is.
*   The `helper-tests` step of `scripts/check.sh` prints `SKIP` in a tree with no `helper/tests/refused_input.sh`, as the other steps that a project does not have yet. `scripts/tests/test_check_gitleaks.sh` runs `scripts/check.sh` in a temporary repository without the helper.
*   Without `--on-target`, `refused_input.sh` also runs 11 valid inputs that must not exit 64. As a normal user they stop at the state directory (exit 1) and change nothing.

## Pre-review exclusions

*   Known limit: the guard delay is an optional last word, so `apply ssh_disable_password_login 300` is a valid apply of plan id `300` with no guard. No input rule can tell it from a forgotten plan id. The executor task always passes the plan id ([followups.md](followups.md)).

*   Known limit: a reverse that the timer starts waits at most 60 seconds for the lock, then exits 1, and nothing retries it (`RemainAfterElapse=no`). The saved state stays, so `pending` lists the plan id and the tool or the operator can reverse it, as in the reboot case ([followups.md](followups.md)).

*   The tool side (the executor, the plan, the guard delay of `packaging/config.toml`) is a later task. This task writes the helper only.
*   `docs/m0-answers.md` is not in this task's file list. The step commands and the guard go into this checklist for the task that writes it.
*   A firewall fix that survives a reboot is out of this task: it needs a change to `/etc/nftables.conf` or to the `ufw` rules, which the operator owns. The design says that the step changes the running ruleset only.
*   A transient timer does not survive a reboot of the target. A reboot inside the guard delay leaves a step without its scheduled reverse, and the saved state stays, so `pending` lists the plan id and the tool can reverse it. The design's "Risks and Mitigations" row "A fix cuts SSH access" names a fault in the target's timer service as what remains, and this checklist records the reboot case for `docs/m0-answers.md`.
*   The follow-ups of TEST-2318 (`docs/tasks/test-2318/followups.md`) about the `inspect` facts stay with the follow-up task that the coordinator collects.
*   The `debian:13` and `ubuntu:24.04` images are test inputs, not pinned in the repository, so rule 20 does not apply. The change adds no dependency: `util-linux` and `systemd` are part of every install of both distributions.

**Spec Review Status:** Verified [✅ LGTM] (round 2)

Spec review: required

## Handoff

*   Step done: build (exec). Helper write modes, refused_input.sh, check.sh step, docs and the m0-answers section, run on Debian 13 and Ubuntu 24.04 containers.
*   Head: the commit "fix: skip helper-tests in a tree without the test (TEST-2319)".
*   Next step: diff review round 1.
*   Files to read: egm_lite_checklist.md ("Step commands and the guard", "Changes beside the items above"), followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
