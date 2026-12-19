# M0 answers

This page answers the questions of the design section [Questions that M0 answers](designs/seawall.md#questions-that-m0-answers), in the design's order. Each answer names the run behind it. The runs:

*   The fact runs of TEST-2318, on 2026-12-17, in throwaway `debian:13` and `ubuntu:24.04` containers with systemd as PID 1. The record is in [docs/tasks/test-2318/](https://github.com/seawallhq/seawall/blob/262b83f29bbfdc431fa668d2efe4d305e3901303/docs/tasks/test-2318/egm_lite_checklist.md), section "Fact commands for docs/m0-answers.md".
*   The step runs of TEST-2319, in the same kind of containers. The record is in [docs/tasks/test-2319/](https://github.com/seawallhq/seawall/blob/262b83f29bbfdc431fa668d2efe4d305e3901303/docs/tasks/test-2319/egm_lite_checklist.md), section "Step commands and the guard for docs/m0-answers.md".
*   The range run of TEST-2320, on 2026-12-17, on the range host. The record is in [docs/tasks/test-2320/](https://github.com/seawallhq/seawall/blob/262b83f29bbfdc431fa668d2efe4d305e3901303/docs/tasks/test-2320/egm_lite_checklist.md), section "Range facts for docs/m0-answers.md".
*   The range run of TEST-2325, on 2026-12-18, on the four machines of [range/](../range/README.md). Its gateway ran in an `aarch64` Linux container on the build machine. The record is in [docs/tasks/test-2325/](https://github.com/seawallhq/seawall/blob/262b83f29bbfdc431fa668d2efe4d305e3901303/docs/tasks/test-2325/egm_lite_checklist.md), section "Range run (2026-12-18)".

Where a container run and the range run differ, the range run wins, and the answer says what differed.

## The command behind each fact and each step type

The commands are the same on Debian 13 and Ubuntu 24.04. Both distributions use nftables as the firewall tool: the helper reads `nft list ruleset` and writes its own table with `nft -f -`. On Ubuntu 24.04, an enabled `ufw` writes its rules through `iptables-nft`. `nft list ruleset` shows them as the tables `ip filter` and `ip6 filter`, and the helper reads them there.

The facts:

| Fact | Command |
| --- | --- |
| `ssh_password_login` | `sshd -T` and its `passwordauthentication` line, then `/etc/ssh/sshd_config` and its `Include` files read with `awk` for `Match` blocks |
| `account_state <name>` | `getent passwd <name>` (exit 2 is `absent`), then `passwd -S <name>` and field 8 of `getent shadow <name>`, the expiry date |
| `listening <port>` | `ss -Hltn`, field 4, then `nft list ruleset` |
| `package_version <name>` | `dpkg-query -W -f='${db:Status-Status} ${Version}\n' <name>` |
| `helper_checksum` | `sha256sum /usr/local/sbin/seawall-helper` |
| `pending` | The folders under `/var/lib/seawall-target/`, then `systemctl list-units --all --plain --no-legend --no-pager --type=timer 'seawall-reverse-*.timer'` |

The step types, each with its reverse:

| Step type | Apply | Reverse |
| --- | --- | --- |
| `ssh_disable_password_login` | Write `/etc/ssh/sshd_config.d/00-seawall.conf` (`root:root`, 0644), `sshd -t`, read `ssh_password_login`, `systemctl try-reload-or-restart ssh.service` | `cp -p` of the saved copy, or `rm -f` when there was none, then `sshd -t` and the same reload |
| `account_lock <name>` | `passwd -S <name>` and `getent shadow <name>` for the prior state, `usermod -L -e 1 <name>`, then `passwd -S` and `getent shadow` | Nothing for a locked account, `usermod -U` for one with a password, `passwd -d` for one with none. Then `chage -E -1 <name>` for no prior expiry date, `chage -E <days> <name>` for one |
| `firewall_restrict_port <port> <addresses>` | `nft -f -` with the table `inet seawall-<plan id>` on stdin, `nft list table`, then read `listening` | `nft delete table inet seawall-<plan id>`, then `nft list tables` |

On the range, both planted machines ran each step type and its reverse as `seawall-write`. The run read each fact back as `seawall-read`. Every `apply`, `confirm` and `reverse` exited 0, and each fact changed and came back as the containers showed.

Unlike the containers, the range machines have their own sshd drop-in, first named `00-seawall-range.conf`. sshd keeps the first value it reads, and that name sorts before the helper's `00-seawall.conf`. Its `PasswordAuthentication yes` then wins, and `apply ssh_disable_password_login` exits 1 with the target as before.

TEST-2325 renamed the range drop-in to `10-seawall-range.conf`. The same limit holds on a real target. A drop-in that sorts before `00-seawall.conf` wins over the helper's, and the step exits 1. The threat model lists it under [limits](threat-model.md#limits-found-in-m0).

## The exact permission rule

The rule is [helper/sudoers.d/seawall](../helper/sudoers.d/seawall):

```text
seawall-read ALL=(root) NOPASSWD: /usr/local/sbin/seawall-helper inspect *
seawall-write ALL=(root) NOPASSWD: /usr/local/sbin/seawall-helper apply *, /usr/local/sbin/seawall-helper confirm *, /usr/local/sbin/seawall-helper reverse *
```

Each key reaches the helper through this line in the `authorized_keys` file of its account, from section 5 of [helper/install.md](../helper/install.md):

```text
restrict,command="set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND" ssh-ed25519 AAAA... seawall-read
```

The rule held against every attempt to pass unexpected input.

| Attempt | Result |
| --- | --- |
| `apply m0x`, `confirm m0x`, `reverse m0x` and `id` as `seawall-read` over SSH | `sudo: a password is required`, exit 1 (range, both planted machines) |
| `inspect pending` as `seawall-write` over SSH | `sudo: a password is required`, exit 1 (range, both planted machines) |
| `inspect pending; id` as `seawall-read` over SSH | `seawall-helper: unknown fact`, exit 64: the forced command splits it into the words `pending;` and `id` (range, both planted machines) |
| `$(id)` and `*` as `seawall-read` over SSH | They reach the helper as literal words, because of `set -f` (containers) |
| `inspect` with no fact, no mode, an unknown mode | `sudo: a password is required`, exit 1, because the rule needs `inspect` and one more word (containers) |
| An unknown fact, a missing or extra argument, the ports `0`, `65536`, `022` and `1a`, names with `;`, `$(id)`, a space, a leading `-` or 33 characters | Refused by the helper, exit 64 (containers) |
| `helper/tests/refused_input.sh --on-target` as root | 313 refused cases passed on both distributions (containers of TEST-2319) |

`sudo -l` as `seawall-read` lists only its rule. The range machines have no root login, so the refused-input test ran on the containers only. It is part of the pass condition of M2.

## How the helper schedules and cancels a reverse

`apply` with a guard delay schedules the reverse with a transient systemd timer:

```text
systemd-run --unit=seawall-reverse-<plan id> --on-active=<delay>s --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no --collect /usr/local/sbin/seawall-helper reverse <plan id>
```

*   `RemainAfterElapse=no` unloads the timer once it fired, and `--collect` unloads the service when it ends, also when it failed. The journal keeps the run and the helper's reason line.
*   `confirm` cancels it with `systemctl stop` of the timer and its service. A unit that is not loaded counts as stopped when `systemctl show -p LoadState --value` gives `not-found`.
*   `apply`, `confirm` and `reverse` take an exclusive `flock` on `/var/lib/seawall-target/.lock`. The timer's reverse waits for it with no time limit, and every other run at most 60 seconds. A `confirm` that gets the lock before the timer's reverse stops that reverse. A `confirm` that comes after it exits 1 with "no applied step".

On the range, both planted machines showed it: `account_lock` with a 30-second delay and no `confirm` was back to `unlocked` with `pending` `none` after 45 seconds. `firewall_restrict_port` with `confirm` inside the delay stayed `restricted` after 45 seconds until a manual `reverse`.

A transient timer does not survive a reboot of the target. The saved state then stays and `pending` lists the plan id.

## The version of each dependency

[docs/dependencies.md](dependencies.md) lists every library with its version in `Cargo.lock`, checked on crates.io on 2026-12-18. Each locked version is the newest stable release on that day.

The design's question names "the two not yet checked". These were `toml` and `clap`, which the Dependencies table first listed as not checked. TEST-2322 checked `toml` when the gateway started to read the scope file, and TEST-2323 checked `clap` when it built the command line.

## The smallest machine that runs the tool, and the machine for the range

The tool of M0 is the gateway, which runs `scope_check` over SSH, and the command line. The executor and the checks and fixes of M1 and M2 do not exist yet. So these are the M0 figures, and a later milestone measures them again.

The figures come from the range run of TEST-2325. The gateway ran in a `rust:1.100.1` container on `aarch64` Linux, built with `cargo build --release --locked` and the workspace's default release profile. An `x86_64` build can differ.

*   Peak resident memory of `seawall-gatewayd` (`VmHWM`) after a `scope_check` of the four range targets and four more checks: 4156 kB.
*   Release binaries: `seawall-gatewayd` 3432856 bytes, `seawall` 1627600 bytes.
*   Record: 11 lines in 5785 bytes, about 530 bytes for each line.

The installed package is another M0 task and is not in these figures.

TEST-2320 measured the machine for the range, and TEST-2325 used the same one. It is an `x86_64` Linux host with `/dev/kvm`, QEMU and the UEFI firmware, and the range needs no root there. The range takes 4 vCPUs and 4 GiB of guest memory. The four QEMU processes used about 2.9 GB resident. The images take 0.95 GB of disk, and a run 1.7 GB in total. [range/README.md](../range/README.md) lists the tools.

## How range machines are provisioned

Each machine boots the official cloud image of its distribution with cloud-init and the NoCloud data source. The section "How a machine is provisioned" of [range/README.md](../range/README.md) gives the steps.

*   The seed is a vfat disk labelled `CIDATA`, built with `mkfs.vfat` and `mcopy` without root.
*   The disk is a qcow2 overlay of at most 8 GiB on the image, with UEFI boot and user-mode networking. Each machine has one forward from `127.0.0.1:<port>` of the range host to its port 22.
*   cloud-init installs a host key of the run. `range/provision.sh` points apt at a dated snapshot, follows [helper/install.md](../helper/install.md), plants the weaknesses on a planted machine and installs the helper last.
*   The builds: Debian 13 genericcloud amd64 `20261209-2687` and Ubuntu 24.04 server cloudimg amd64 `release-20261213`, with the apt snapshot `20261216T000000Z`.

`range/up.sh` took 47 to 78 seconds in the TEST-2320 runs and 41 seconds in the TEST-2325 run, with the images already downloaded.

## The M0 pass condition

The design's section [Milestones](designs/seawall.md#milestones) gives the pass condition of M0. The range run of TEST-2325 on 2026-12-18 shows each part:

*   The helper's four modes work on both distributions in the range. On `debian-planted` and `ubuntu-planted`, `inspect` read the six facts. `apply`, `confirm` and `reverse` of the three step types each exited 0 and changed the facts as expected.
*   Each question above has a written answer on this page.
*   The gateway wrote the record. It ran `scope_check` against the four machines, gave `clean` for each, and `refused` with `host_key_mismatch` after the run changed a pinned key. `scripts/verify_chain.py` accepted the exported record with exit 0. A copy with one changed character in line 5 made it exit 1. It named line 6, the first line whose `prev` no longer matches.
