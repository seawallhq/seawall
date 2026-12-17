# Checklist: M0-H Test range: virtual machines and the test scope file

Macro task: 01a283af-7f50-714b-b29d-43f0fd9a84f7
Task id: test-2320
Branch: task/test-2320
Review baseline: 082b878d92f4730432f0af18a188c449019b3939
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Vocabulary" (Range, Scope file), "What the tool places on a target", "Closed lists", "Check files", "Test range", "Questions that M0 answers", "Milestones" and "Target Files to Create/Modify", "9. `range/` (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 6, shellcheck, and "The integration check"), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (keep tests away from real servers, user SSH keys and virtual machines outside their own names)

## Goal

Add the scripts that start and stop the four range machines, with the helper and both accounts installed: two per distribution (Debian 13 and Ubuntu 24.04), one with every planted weakness and one with none. Record the machine that runs the range and how the machines are provisioned, for `docs/m0-answers.md`.

## Dependency

M0-F (TEST-2318) merged to `main` as 082b878, the review baseline. The branch starts there.

## Owner decision: where the range runs

The owner answered on 2026-12-17 (the Macro task's "Owner decision"). The range runs on the owner's homelab node, reached over SSH. Its address, host name, SSH user, OS release and folder paths are in no tracked file: the owner keeps them outside the repository ("Coordinator decisions"). Checked again on 2026-12-17 over SSH: x86_64 with KVM, 6 CPUs, 30 GB of memory with about 20 GB free. The user is unprivileged, in group `kvm`, and `/dev/kvm` is mode 0666. QEMU from the distribution is `/usr/libexec/qemu-kvm` with `/usr/bin/qemu-img`, and its netdev backends include `user` and `passt`. `/usr/share/edk2/ovmf` holds OVMF, and `/usr/share/seabios` is missing. `mkfs.vfat`, `mcopy`, `python3`, `curl`, `sha256sum` and `ssh-keygen` exist, and `xorriso`, `genisoimage`, `cloud-localds`, `virsh` and `virt-install` do not. The range folder `<range dir>` is owned by the user, with 160 GB free. The user has no sudo. The node also runs production services.

## Design choices

*   Unprivileged: no root, no libvirt, no bridge or tap. Each machine is one `qemu-kvm` process of the user, started in the background under `setsid timeout` with a pid file (not `-daemonize`: a daemon leaves `timeout`), with user-mode networking and one host forward `127.0.0.1:<port>` to guest port 22. Nothing listens on the node's network address, because the planted machines allow password login.
*   Small: each machine has 1 vCPU and 1 GiB of memory (4 GiB for the range), and a qcow2 overlay of at most 8 GiB on the downloaded cloud image. A run's files are under the range folder `<range dir>` (`SEAWALL_RANGE_DIR`, from the environment or the untracked `range/local.env`, with no default), never under the home folder.
*   Provisioning: official cloud images with cloud-init, NoCloud data source. `up.sh` writes `user-data` and `meta-data` for each machine and puts them on a small vfat disk labelled `CIDATA` with `mkfs.vfat` and `mcopy`, which need no root. The user-data's `bootcmd` stops and masks `apt-daily.timer`, `apt-daily-upgrade.timer` and `unattended-upgrades`. `write_files` puts one provision script and a staging copy of the helper under `/var/lib/seawall-range/`, and `runcmd` runs the script. The script starts with `set -eu`, so it stops at the first error, and an `EXIT` trap writes the line `seawall-range: provision failed` to the serial console (`/dev/ttyS0`) when it exits non-zero. Every `apt-get` call runs with `DEBIAN_FRONTEND=noninteractive` and `-o DPkg::Lock::Timeout=300`. The script first points apt at the dated snapshot of `machines.toml` (below), then follows `helper/install.md` and does, in order: the packages, both accounts, the permission rule, the two public keys with their forced command, every weakness of a planted machine (with `systemctl try-reload-or-restart ssh` and `systemctl enable --now` of the 8080 service), and as its last command `install -m 0755` of the staging copy to `/usr/local/sbin/seawall-helper`. Nothing writes the helper's own path before that last command.
*   The scripts run on the range host, from a copy of the repository there (`range/` and `helper/`). The tool's machine reaches the machines through those forwards: on the range host itself, or over `ssh -L` with the same port numbers.

## Change targets

- [x] `range/machines.toml` (create): the images and the four machines.
    - One `[image.<name>]` table per distribution: the download URL of a dated release build of the official cloud image and its SHA-256. Release builds only, never a daily: `https://cloud.debian.org/images/cloud/trixie/<YYYYMMDD-NNNN>/debian-13-genericcloud-amd64-<YYYYMMDD-NNNN>.qcow2` (not `trixie/daily/`) and `https://cloud-images.ubuntu.com/releases/noble/release-<YYYYMMDD>/ubuntu-24.04-server-cloudimg-amd64.img`. The SHA-256 is computed locally after the file matches the directory's published `SHA512SUMS` (Debian) or `SHA256SUMS` (Ubuntu). Both are the newest release build on the day of the change (rule 20).
    - Each `[image.<name>]` table also has `planted_package`, `planted_version` (the release suite) and `fixed_version` (the security suite), and `apt_snapshot`, a timestamp `<YYYYMMDDTHHMMSSZ>` at which both versions are in the indexes. The live indexes list only the newest version of a package, so a live pin breaks at the next security update or Debian point release. The provision script replaces the image's apt sources with the snapshot of that timestamp: on Debian `http://snapshot.debian.org/archive/debian/<ts>/` for `trixie` and `http://snapshot.debian.org/archive/debian-security/<ts>/` for `trixie-security`, on Ubuntu `http://snapshot.ubuntu.com/ubuntu/<ts>/` for `noble` and `noble-security`. Each `apt-get` call adds `-o Acquire::Check-Valid-Until=false`, because a snapshot's `Release` file can be past its `Valid-Until`. Verified on 2026-12-17 by the first `up.sh` run: the apt of both distributions reads the release and security suites from the snapshot of `20261216T000000Z`, and `apt-cache policy` lists only those sources.
    - Four `[[machine]]` entries with `name`, `image`, `planted` (`true` or `false`) and `ssh_port`: `debian-planted` 2201, `debian-clean` 2202, `ubuntu-planted` 2203, `ubuntu-clean` 2204. Memory, vCPUs and disk size are one `[defaults]` table (1024 MiB, 1, 8 GiB).
    - The format is flat on purpose: `up.sh` reads it with `awk`, one `key = value` per line, and refuses any other line with a one-line reason and exit 1.
- [x] `range/up.sh` (create): POSIX `sh`, `set -eu`. Steps:
    1.  Refuse to start when `/dev/kvm` is not readable and writable, when `qemu-kvm` (`/usr/libexec/qemu-kvm`, or `qemu-system-x86_64` on `PATH`), `qemu-img`, `mkfs.vfat`, `mcopy`, `ssh-keygen`, `ssh` or `curl` is missing, when `<dir>/run/` exists (a previous run, live or not: "run down.sh first"), or when a forward port is in use. Exit 1 with a one-line reason. Nothing is started.
    2.  Download each image once to `<dir>/images/` and check its SHA-256 against `machines.toml`. A mismatch removes the file and exits 1.
    3.  Create `<dir>/run/`: per run, an ed25519 read key and write key for the tool (the public halves go into `authorized_keys` as `helper/install.md` says), one ed25519 host key per machine, and a random password for the planted account. Private keys are mode 0600 in `<dir>/run/`, never in the repository.
    4.  For each machine, write its cloud-init seed: the host key (`ssh_keys`, with `ssh_genkeytypes: []` and `ssh_deletekeys: true`, so the guest has no other host key), the packages, `helper/seawall-helper`, `helper/sudoers.d/seawall`, the two accounts, the keys and, when planted, the weaknesses below, in the order of "Provisioning". `ssh_pwauth` is true for a planted machine and false for a clean one. Create a qcow2 overlay and start `setsid timeout -k 20 "$SEAWALL_RANGE_LIFETIME" qemu-kvm ...` in the background, with stdin from `/dev/null` and output to `<dir>/run/<name>.qemu.log`. `SEAWALL_RANGE_LIFETIME` is a fallback limit only, default 4 hours (`4h`). The `qemu-kvm` options: `-machine q35`, `-enable-kvm`, `-cpu host`, `-m`, `-smp`, `-display none`, `-monitor none`, `-serial file:<dir>/run/<name>.console`, `-pidfile <dir>/run/<name>.pid`, `-drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd`, `-drive if=pflash,format=raw,unit=1,file=<dir>/run/<name>.vars.fd` (a copy of `/usr/share/edk2/ovmf/OVMF_VARS.fd`), `-drive if=virtio,format=qcow2,file=<dir>/run/<name>.qcow2` (the overlay), `-drive if=virtio,format=raw,file=<dir>/run/<name>.seed.img` (the seed disk), `-netdev user,id=net0,hostfwd=tcp:127.0.0.1:<port>-:22` and `-device virtio-net-pci,netdev=net0`. Checked on the range host on 2026-12-17: both OVMF files exist (non-secure-boot builds, so no `smm=on`), and `q35` is an alias of the distribution's newest q35 machine type. `up.sh` fails when a pid file does not appear within 10 seconds.
    5.  Wait for each machine, at most 600 seconds in total (`SEAWALL_RANGE_TIMEOUT`): ready when `ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o UserKnownHostsFile=<dir>/run/known_hosts -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -i <read key>`, where `known_hosts` holds only the host keys of step 3, prints a `helper_checksum` equal to `sha256sum helper/seawall-helper`. The provision script installs the helper as its last command, so this also says the packages, the accounts and the weaknesses are in place. A machine whose console file holds `seawall-range: provision failed` has failed at once: `up.sh` stops waiting for it and takes the failure path.
    6.  Write `<dir>/run/scope.toml` (below) and print, for each machine, its name, port and state. Exit 0 only when all four are ready.
    -   On any failure after the first `qemu-kvm` started, and on `HUP`, `INT` or `TERM`, `up.sh` runs `down.sh` so that no machine stays running, prints the path `<dir>/logs/` where the console and QEMU logs were kept, then exits 1.
- [x] `range/provision.sh` (create, added during exec): the provision script of step 4 of `up.sh` and of "Design choices", in a file of its own, so that shellcheck checks it. `up.sh` puts it on each machine with `write_files`, with its settings in `/var/lib/seawall-range/provision.env`. `docs/designs/seawall.md` section "9. `range/` (M0)" lists it.
- [x] `range/down.sh` (create): POSIX `sh`. For each pid file in `<dir>/run/`, stop the process when its command line is `qemu-kvm` (or `qemu-system-x86_64`) of this user: `TERM`, then `KILL` after 20 seconds. A pid file whose process is gone or is another program is only removed. Then replace `<dir>/logs/` with the `*.console` and `*.qemu.log` files of `<dir>/run/`, so the logs of the last run stay for reading, and delete `<dir>/run/` (overlays, seeds, variables copies, keys, scope copy). The images and `<dir>/logs/` stay. It succeeds when nothing runs, so it can run twice. Exit 1 when a machine is still running after `KILL`.
- [x] `range/scope.toml` (create): the test scope file. One `[[target]]` per machine with `name`, `address = "127.0.0.1"`, `port` and `host_key = ""`. `up.sh` writes the run copy `<dir>/run/scope.toml` with the `host_key` of each machine (its public host key line) filled in, so that the tool pins this run's keys. [⏳ ACK] The gateway's scope file format is not written yet (`crates/gateway/src/scope.rs`, another M0 task). This task fixes the fields above, and that task reads them or changes this file and `up.sh` with it.
- [x] `range/README.md` (create): what the range is for, the range host and what it needs, how to copy the folders there, `up.sh` and `down.sh` with their variables, how the tool's machine reaches the forwards, that every test ends with `down.sh`, `<dir>/run/<name>.console` as the place to read cloud-init progress during a run and `<dir>/logs/<name>.console` after a failed `up.sh` or after `down.sh`, the `ssh` options of step 5 for the tool's own tests, that a dated image build can disappear from the mirror so a failed download means moving the pin, and that the `apt_snapshot` timestamp and the two package versions move together with a new image pin, and a table, with the package values from `machines.toml`, of what is planted where with the fact value that each planted and each clean machine gives.
- [x] [seawall.md](../../designs/seawall.md) "Test range" (modify, rule 18): the machines run unprivileged under QEMU with user-mode networking, forwards bound to `127.0.0.1`, provisioned from cloud images with cloud-init. One or two sentences, and a link to `range/README.md`.
- [x] Section "Range facts for docs/m0-answers.md" of this checklist (fill during exec): the range host and what it needs (memory, disk, CPU, virtualization, the tools), the image builds, how a machine is provisioned, how long `up.sh` and `down.sh` took, and the peak memory and disk use of a run.
- [x] Run `shellcheck range/up.sh range/down.sh`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

### Planted weaknesses

One per check file of the design, on each planted machine. A clean machine has none of them.

| Check file | Planted machine | Fact and value on the planted machine | Value on the clean machine |
| --- | --- | --- | --- |
| `ssh-password-login.toml` | `PasswordAuthentication yes` in `/etc/ssh/sshd_config.d/00-seawall-range.conf`, which sorts before `50-cloud-init.conf` and `60-cloudimg-settings.conf`, then `systemctl try-reload-or-restart ssh` (Ubuntu 24.04 starts `ssh` through `ssh.socket`, so the service can be stopped at that time, and a plain reload fails) | `ssh_password_login`: `enabled` | `disabled` (the same file with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`) |
| `default-account-unlocked.toml` | Account `guest` with the run's random password | `account_state guest`: `unlocked` | `absent` |
| `management-port-public.toml` | A TCP listener on `0.0.0.0:8080` (a systemd service with `DynamicUser=yes` running `python3 -m http.server 8080 --directory /var/lib/seawall-range/www`, an empty folder, so the listener serves none of the guest's files), no firewall rules | `listening 8080`: `non-local firewall=allowed` | `not-listening` |
| `package-below-fixed.toml` | `apt-get install <planted_package>=<planted_version>` from the snapshot's release suite, below the version of the security suite, then `apt-mark hold` | `package_version <name>`: `<planted_version>` | `<fixed_version>` (`apt-get install <planted_package>=<fixed_version>`) |

The planted package, chosen during exec: `libde265-0`, a package not in either cloud image, with a security update after the release on both Debian 13 and Ubuntu 24.04, and with the release version still installable from the snapshot's release suite. Verified on 2026-12-17 against the snapshot indexes and on the range. Both versions are in the range facts section and in `range/README.md`.

## Test plan

On the range host, from a copy of the branch's `range/` and `helper/`:

*   `range/up.sh` exits 0 and prints four machines ready. `pgrep -u <range user> -c qemu-kvm` is 4, and `ss -Hltn` shows the four forwards on `127.0.0.1` only.
*   For each machine, over SSH with the run's read key and its pinned host key, as `seawall-read`: `helper_checksum` equals `sha256sum helper/seawall-helper`, and the four facts of the table give the planted or the clean value. As `seawall-write`, `apply x` reaches the helper and gets exit 64 ("mode not implemented").
*   A connection with a host key other than the pinned one is refused (`StrictHostKeyChecking=yes` with an empty `known_hosts`).
*   `free -m` during the run: the range uses at most about 4.5 GiB. `du -sh <dir>` after the run gives the disk use.
*   `range/down.sh` exits 0. Afterwards no `qemu-kvm` of the user runs, the forward ports are free and `<dir>/run/` is gone. A second `down.sh` exits 0.
*   Failure paths, each ending with no `qemu-kvm` of the user: `up.sh` with a wrong SHA-256 in a copy of `machines.toml` exits 1 before any start. `up.sh` while a forward port is taken exits 1 before any start. `up.sh` with `SEAWALL_RANGE_TIMEOUT=5` exits 1 and stops the machines it started. `kill -TERM` of a running `up.sh` stops them too.
*   `up.sh` a second time without `down.sh` exits 1 (`<dir>/run/` exists) and starts nothing. After a `down.sh`, `up.sh` starts again.
*   On each distribution, from the snapshot sources of `machines.toml`: the planted machine installs `<planted_version>` and the clean machine `<fixed_version>` of the planted package, and `apt-cache policy` on each machine lists only snapshot.debian.org or snapshot.ubuntu.com sources.
*   On Ubuntu, the planted machine's `sshd -T` shows `passwordauthentication yes` after provisioning, whether `ssh.service` ran or not at `runcmd` time.
*   After `up.sh` with `SEAWALL_RANGE_TIMEOUT=5`, the four `<name>.console` and `<name>.qemu.log` files are in `<dir>/logs/`, and `up.sh` printed that path.
*   A provision script that fails (a copy of `machines.toml` with a wrong `planted_version`) writes `seawall-range: provision failed` to the console, and `up.sh` exits 1 well before `SEAWALL_RANGE_TIMEOUT`.
*   `up.sh` with `SEAWALL_RANGE_LIFETIME=900` exits 0. 900 seconds after the start, no `qemu-kvm` of the user runs. `down.sh` then exits 0.

## Range facts for docs/m0-answers.md

Measured on 2026-12-17 on the range host.

*   The machine that runs the range: the owner's homelab node, reached over SSH. x86_64 with KVM, 6 CPUs, 30 GB of memory, hardware virtualization through `/dev/kvm` (an unprivileged user in group `kvm`). QEMU from the distribution as `/usr/libexec/qemu-kvm` with `qemu-img`, UEFI firmware from `/usr/share/edk2/ovmf`, user-mode networking. Tools: `mkfs.vfat`, `mcopy`, `ssh`, `ssh-keygen`, `curl`, `sha256sum`, `ss`, `setsid`, `timeout`, `base64`. No root and no sudo: the range runs unprivileged. The files are under the range folder `<range dir>` (160 GB free), outside the home folder, which has 13 GB free.
*   What the range needs: 4 vCPUs and 4 GiB of guest memory (1 vCPU and 1 GiB for each machine). Measured: each `qemu-kvm` process used 700 to 760 MB resident, about 2.9 GB for the four, and the host's used memory rose by about 3.2 GB. Disk: 0.95 GB for the two images, 0.63 GB for a run's overlays and seeds, 1.7 GB in total during a run.
*   The image builds: Debian 13 genericcloud amd64 `20261209-2687` and Ubuntu 24.04 server cloudimg amd64 `release-20261213`, the newest release builds on 2026-12-17. The apt snapshot: `20261216T000000Z`.
*   How a machine is provisioned: the official cloud image with cloud-init and the NoCloud data source, from a vfat seed disk labelled `CIDATA` that `mkfs.vfat` and `mcopy` build without root. A qcow2 overlay of at most 8 GiB on the image, UEFI boot, user-mode networking with one forward `127.0.0.1:<port>` to guest port 22. cloud-init installs a per-run host key, and `range/provision.sh` points apt at the dated snapshot, then follows `helper/install.md`, plants the weaknesses on a planted machine and installs the helper last.
*   The planted package: `libde265-0`. Debian 13: `1.0.15-1+deb13u2` planted (`trixie`), `1.1.3-0+deb13u1` fixed (`trixie-security`). Ubuntu 24.04: `1.0.15-1build3` planted (`noble`), `1.0.15-1ubuntu0.2` fixed (`noble-security`).
*   Timings with the images downloaded: `up.sh` 47 to 78 seconds until all four machines were ready, `down.sh` under 1 second. The first download of both images took under a minute.

### Test plan results (2026-12-17)

*   `up.sh` exited 0 with four machines ready. `pgrep -u <range user> -c qemu-kvm` was 4, and `ss -Hltn` showed the four forwards on `127.0.0.1` only.
*   On each machine, as `seawall-read` with the run's key and pinned host key: `helper_checksum` equal to `sha256sum helper/seawall-helper`, and the four facts gave the planted values on the planted machines and the clean values on the clean ones (the table of `range/README.md`). As `seawall-write`, `apply x` exited 64 with `mode not implemented`.
*   Note after the rebase onto `57453ffde55a14b40d209bc40a1757cf644b3992`: the `apply x` result above predates the rebase. The new base brings the helper's `apply`, `confirm` and `reverse` modes, so the new helper refuses `apply x` as an unknown step type, still with exit 64 but with another message. The range scripts do not depend on it: `range/up.sh` waits only for `helper_checksum`.
*   With an empty `known_hosts`, `StrictHostKeyChecking=yes` refused the connection (exit 255).
*   On both planted machines, `apt-cache policy` listed only the snapshot sources, with `libde265-0` installed at the planted version and the fixed version as the candidate. `ssh_password_login` was `enabled` on the Ubuntu planted machine, which reads `sshd -T`.
*   `down.sh` exited 0. No `qemu-kvm` of the user ran, the ports were free, `<dir>/run/` was gone and `<dir>/logs/` held the eight logs. A second `down.sh` exited 0.
*   Failure paths, each ending with no `qemu-kvm` of the user: a wrong SHA-256 exited 1 before any start, and removed only the downloaded file of the wrong pin. A taken forward port exited 1 before any start. `SEAWALL_RANGE_TIMEOUT=5` exited 1, stopped the four machines and printed the logs path, where the four consoles and QEMU logs were. `kill -TERM` of a running `up.sh` stopped the four machines. A wrong `planted_version` wrote `seawall-range: provision failed (exit 100)` to the console, and `up.sh` exited 1 after 30 seconds.
*   A second `up.sh` without `down.sh` exited 1 (`<dir>/run/` exists) and started nothing.
*   `up.sh` with `SEAWALL_RANGE_LIFETIME=900` exited 0. 938 seconds after the start, no `qemu-kvm` of the user ran, and `down.sh` then exited 0.

## Pre-review exclusions

*   `docs/m0-answers.md` is not in this task's file list. The range facts go into this checklist for the task that writes it, as M0-F did with the fact commands.
*   The range tests themselves, `.github/workflows/integration.yml` and `scripts/check-integration.sh` belong to the task that adds the first range test ("The integration check" in AGENTS.md). `scripts/check.sh` does not run `up.sh`: it needs hardware virtualization.
*   The `checks-library/` files are M1. This task plants the weaknesses that they will detect and names the planted package.
*   The tool's own keys from `seawall init` (`crates/cli/`) do not exist yet. The range uses per-run test keys. A later task can install the tool's keys instead.
*   Health checks (`tcp_connect`, M2) need a forward of port 8080. Not added until the task that needs it.
*   Debian 13 and Ubuntu 24.04 are a design decision (rule 20). The image builds are pins under rule 20.

## Known risks

Round 2 of the spec review was the last round (rule 14). Its three P1 findings are fixed in this checklist, but no review round has checked the fixes. The diff reviewer checks each against the code:

*   Package pins not durable: apt sources on the dated snapshot `apt_snapshot` of `machines.toml` (snapshot.debian.org, snapshot.ubuntu.com), with a test-plan line that installs both versions on each distribution.
*   `ssh` reload on Ubuntu 24.04 with `ssh.service` not running: `systemctl try-reload-or-restart ssh`, and the provision script runs with `set -eu`.
*   Console logs deleted on failure: `down.sh` keeps the `*.console` and `*.qemu.log` files in `<dir>/logs/`, `up.sh` prints that path when it fails, and the README names it.

## Code-review fixes

From the triage in `code-review.md`, findings 1, 2, 3, 4, 6, 7, 8 and 9. Finding 5 is item 5 of `followups.md`.

1.  `range/down.sh` no longer removes a pid file after `TERM`. When a machine still runs after `KILL`, `<dir>/run/` stays with its pid files, so a second `down.sh` tries again. Fixes item 1 of `followups.md`.
2.  `range/up.sh` writes `<name>.launcher.pid` with the pid of the `timeout(1)` process right after the start, and `range/down.sh` stops that launcher too. `timeout` passes `TERM` on to `qemu-kvm`, so a machine with no qemu pid file yet stops. Fixes item 2 of `followups.md`.
3.  `range/down.sh` stops a process only when its command line also has the argument `seawall-range-<name>` of the pid file's machine, so a reused pid of another process of the user is left alone.
4.  `range/up.sh` checks before any start that `range/scope.toml` lists the same names and ports as the machines file, and dies otherwise.
5.  `range/up.sh` refuses a `SEAWALL_RANGE_LIFETIME` of zero (`0`, `0h`, `00s`), which `timeout(1)` reads as no limit.
6.  `range/up.sh` refuses an `ssh_port` above 65535. Fixes item 4 of `followups.md`.
7.  `range/up.sh` takes the password with `head -c 24` instead of `dd bs=24 count=1`, which a short read can cut.
8.  `range/README.md` gives the measured 47 to 78 seconds for `up.sh`. Fixes item 3 of `followups.md`.

Checks on the range host on 2026-12-17: `down.sh` on a test run folder stopped a `timeout` launcher of its machine, and left alone a `sleep` behind a qemu pid file and a launcher whose command line named another machine. `TERM` to a `setsid timeout` launcher stopped its child. `up.sh` died before any start for a machines copy with a renamed machine, with a changed port, and with port 70000, and the unchanged files passed the scope check (the run stopped at a taken port 2201). On the Mac, a lifetime of `0`, `0h` and `00s` died. No machine was started for these checks.

## Coordinator decisions

### Diff review round 4 (rebase), finding 1 [P1]: the range node's SSH user and address

Decision: approve a fix (rule 15). One decision round follows, `## Round 5 (decision)`.

*   Remove the range node's address, SSH user, host name, OS release and folder paths that identify the owner's machine from every tracked file of this branch, records included. Use placeholders such as `<range user>@<range host>` and `<range dir>`, and write "the owner's homelab node, reached over SSH" in prose. Keep the facts that `docs/m0-answers.md` needs in general form.
*   The range scripts take the host, the user and the folder from the environment (`SEAWALL_RANGE_HOST`, `SEAWALL_RANGE_USER`, `SEAWALL_RANGE_DIR`) or from the untracked `range/local.env`, which `.gitignore` lists, never from a tracked file. `range/README.md` says so.
*   No history rewrite: the owner accepted on 2026-12-17 that the earlier commits and pull request refs keep these values. The fix comes as new commits.
*   Fix the P3 of the round (item 7 of `followups.md`) when the fix is trivial.

Accepted by: coordinator

The fix: `range/up.sh` and `range/down.sh` have no default folder and refuse to start without `SEAWALL_RANGE_DIR`. `range/README.md` has a "Local settings" section, placeholders for the host, the user and the folder, and the P3 fix. This checklist, `spec-review.md` (triage of round 1) and `diff-review.md` (round 4) use the placeholders and general facts.

Spec review: required

## Handoff

*   Step done: the coordinator decision fix for round 4 finding 1 [P1] ("Coordinator decisions"), and the P3 of followups item 7. No history rewrite.
*   Range scripts read `SEAWALL_RANGE_DIR` from the environment or the untracked `range/local.env` (in `.gitignore`), with no default. Placeholders replace the node's user, address, OS release and folder in range/README.md and the records.
*   Last reviewed head: b45dc8ec6476edf0d83157230ae21590ccf9f258.
*   Next step: `## Round 5 (decision)` of diff-review.md, against the last reviewed head. Then push.
*   Files to read: docs/tasks/test-2320/egm_lite_checklist.md ("Coordinator decisions"), range/README.md, range/up.sh, range/down.sh.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable. Risk accepted and opaque-box empirical test strictly scheduled.
