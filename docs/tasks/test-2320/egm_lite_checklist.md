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

The owner answered on 2026-12-17 (the Macro task's "Owner decision"). The range runs on the owner's homelab first node, reached over SSH as `seawall-range@192.168.1.220`. Checked again on 2026-12-17 over SSH: RHEL 10.1, kernel 6.12.0, x86_64, 6 CPUs, 30 GB of memory with about 20 GB free. The user is in group `kvm` and `/dev/kvm` is mode 0666. QEMU 10.1.0 is `/usr/libexec/qemu-kvm` with `/usr/bin/qemu-img`, and its netdev backends include `user` and `passt`. `/usr/share/edk2/ovmf` holds OVMF, and `/usr/share/seabios` is missing. `mkfs.vfat`, `mcopy`, `python3`, `curl`, `sha256sum` and `ssh-keygen` exist, and `xorriso`, `genisoimage`, `cloud-localds`, `virsh` and `virt-install` do not. `/srv/seawall-range` is owned by the user, with 160 GB free. The user has no sudo. The node also runs production Kubernetes.

## Design choices

*   Unprivileged: no root, no libvirt, no bridge or tap. Each machine is one `qemu-kvm` process of the user, started in the background under `setsid timeout` with a pid file (not `-daemonize`: a daemon leaves `timeout`), with user-mode networking and one host forward `127.0.0.1:<port>` to guest port 22. Nothing listens on the node's network address, because the planted machines allow password login.
*   Small: each machine has 1 vCPU and 1 GiB of memory (4 GiB for the range), and a qcow2 overlay of at most 8 GiB on the downloaded cloud image. A run's files are under `/srv/seawall-range` by default (`SEAWALL_RANGE_DIR`), never under `/home`.
*   Provisioning: official cloud images with cloud-init, NoCloud data source. `up.sh` writes `user-data` and `meta-data` for each machine and puts them on a small vfat disk labelled `CIDATA` with `mkfs.vfat` and `mcopy`, which need no root. The user-data's `bootcmd` stops and masks `apt-daily.timer`, `apt-daily-upgrade.timer` and `unattended-upgrades`. `write_files` puts one provision script and a staging copy of the helper under `/var/lib/seawall-range/`, and `runcmd` runs the script. The script follows `helper/install.md` and does, in order: the packages, both accounts, the permission rule, the two public keys with their forced command, every weakness of a planted machine (with the `ssh` reload and `systemctl enable --now` of the 8080 service), and as its last command `install -m 0755` of the staging copy to `/usr/local/sbin/seawall-helper`. Nothing writes the helper's own path before that last command.
*   The scripts run on the range host, from a copy of the repository there (`range/` and `helper/`). The tool's machine reaches the machines through those forwards: on the range host itself, or over `ssh -L` with the same port numbers.

## Change targets

- [ ] `range/machines.toml` (create): the images and the four machines.
    - One `[image.<name>]` table per distribution: the download URL of a dated release build of the official cloud image and its SHA-256. Release builds only, never a daily: `https://cloud.debian.org/images/cloud/trixie/<YYYYMMDD-NNNN>/debian-13-genericcloud-amd64-<YYYYMMDD-NNNN>.qcow2` (not `trixie/daily/`) and `https://cloud-images.ubuntu.com/releases/noble/release-<YYYYMMDD>/ubuntu-24.04-server-cloudimg-amd64.img`. The SHA-256 is computed locally after the file matches the directory's published `SHA512SUMS` (Debian) or `SHA256SUMS` (Ubuntu). Both are the newest release build on the day of the change (rule 20).
    - Each `[image.<name>]` table also has `planted_package`, `planted_version` (the release pocket) and `fixed_version` (the security pocket).
    - Four `[[machine]]` entries with `name`, `image`, `planted` (`true` or `false`) and `ssh_port`: `debian-planted` 2201, `debian-clean` 2202, `ubuntu-planted` 2203, `ubuntu-clean` 2204. Memory, vCPUs and disk size are one `[defaults]` table (1024 MiB, 1, 8 GiB).
    - The format is flat on purpose: `up.sh` reads it with `awk`, one `key = value` per line, and refuses any other line with a one-line reason and exit 1.
- [ ] `range/up.sh` (create): POSIX `sh`, `set -eu`. Steps:
    1.  Refuse to start when `/dev/kvm` is not readable and writable, when `qemu-kvm` (`/usr/libexec/qemu-kvm`, or `qemu-system-x86_64` on `PATH`), `qemu-img`, `mkfs.vfat`, `mcopy`, `ssh-keygen`, `ssh` or `curl` is missing, when a pid file of a previous run exists, or when a forward port is in use. Exit 1 with a one-line reason. Nothing is started.
    2.  Download each image once to `<dir>/images/` and check its SHA-256 against `machines.toml`. A mismatch removes the file and exits 1.
    3.  Create `<dir>/run/`: per run, an ed25519 read key and write key for the tool (the public halves go into `authorized_keys` as `helper/install.md` says), one ed25519 host key per machine, and a random password for the planted account. Private keys are mode 0600 in `<dir>/run/`, never in the repository.
    4.  For each machine, write its cloud-init seed: the host key (`ssh_keys`), the packages, `helper/seawall-helper`, `helper/sudoers.d/seawall`, the two accounts, the keys and, when planted, the weaknesses below, in the order of "Provisioning". `ssh_pwauth` is true for a planted machine and false for a clean one. Create a qcow2 overlay and start `setsid timeout -k 20 "$SEAWALL_RANGE_LIFETIME" qemu-kvm ...` in the background, with stdin from `/dev/null` and output to `<dir>/run/<name>.qemu.log`. `SEAWALL_RANGE_LIFETIME` is a fallback limit only, default 4 hours (`4h`). The `qemu-kvm` options: `-machine q35`, `-enable-kvm`, `-cpu host`, `-m`, `-smp`, `-display none`, `-monitor none`, `-serial file:<dir>/run/<name>.console`, `-pidfile <dir>/run/<name>.pid`, `-drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd`, `-drive if=pflash,format=raw,unit=1,file=<dir>/run/<name>.vars.fd` (a copy of `/usr/share/edk2/ovmf/OVMF_VARS.fd`), the overlay, the seed disk and `-netdev user,hostfwd=tcp:127.0.0.1:<port>-:22`. Checked on the range host on 2026-12-17: both OVMF files exist (non-secure-boot builds, so no `smm=on`), and `q35` is an alias of `pc-q35-rhel10.2.0`. `up.sh` fails when a pid file does not appear within 10 seconds.
    5.  Wait for each machine, at most 600 seconds in total (`SEAWALL_RANGE_TIMEOUT`): ready when `ssh` with the read key, `StrictHostKeyChecking=yes` and a `known_hosts` file holding only the host key of step 3 prints a `helper_checksum` equal to `sha256sum helper/seawall-helper`. The provision script installs the helper as its last command, so this also says the packages, the accounts and the weaknesses are in place.
    6.  Write `<dir>/run/scope.toml` (below) and print, for each machine, its name, port and state. Exit 0 only when all four are ready.
    -   On any failure after the first `qemu-kvm` started, and on `HUP`, `INT` or `TERM`, `up.sh` runs `down.sh` so that no machine stays running, then exits 1.
- [ ] `range/down.sh` (create): POSIX `sh`. For each pid file in `<dir>/run/`, stop the process when its command line is `qemu-kvm` (or `qemu-system-x86_64`) of this user: `TERM`, then `KILL` after 20 seconds. A pid file whose process is gone or is another program is only removed. Then delete `<dir>/run/` (overlays, seeds, variables copies, console and QEMU logs, keys, scope copy). The images stay. It succeeds when nothing runs, so it can run twice. Exit 1 when a machine is still running after `KILL`.
- [ ] `range/scope.toml` (create): the test scope file. One `[[target]]` per machine with `name`, `address = "127.0.0.1"`, `port` and `host_key = ""`. `up.sh` writes the run copy `<dir>/run/scope.toml` with the `host_key` of each machine (its public host key line) filled in, so that the tool pins this run's keys. [⏳ ACK] The gateway's scope file format is not written yet (`crates/gateway/src/scope.rs`, another M0 task). This task fixes the fields above, and that task reads them or changes this file and `up.sh` with it.
- [ ] `range/README.md` (create): what the range is for, the range host and what it needs, how to copy the folders there, `up.sh` and `down.sh` with their variables, how the tool's machine reaches the forwards, that every test ends with `down.sh`, `<dir>/run/<name>.console` as the place to read cloud-init progress when a machine does not become ready, that a dated image build can disappear from the mirror so a failed download means moving the pin, and a table, with the package values from `machines.toml`, of what is planted where with the fact value that each planted and each clean machine gives.
- [ ] [seawall.md](../../designs/seawall.md) "Test range" (modify, rule 18): the machines run unprivileged under QEMU with user-mode networking, forwards bound to `127.0.0.1`, provisioned from cloud images with cloud-init. One or two sentences, and a link to `range/README.md`.
- [ ] Section "Range facts for docs/m0-answers.md" of this checklist (fill during exec): the range host and what it needs (memory, disk, CPU, virtualization, the tools), the image builds, how a machine is provisioned, how long `up.sh` and `down.sh` took, and the peak memory and disk use of a run.
- [ ] Run `shellcheck range/up.sh range/down.sh`, `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

### Planted weaknesses

One per check file of the design, on each planted machine. A clean machine has none of them.

| Check file | Planted machine | Fact and value on the planted machine | Value on the clean machine |
| --- | --- | --- | --- |
| `ssh-password-login.toml` | `PasswordAuthentication yes` in `/etc/ssh/sshd_config.d/00-seawall-range.conf`, which sorts before `50-cloud-init.conf` and `60-cloudimg-settings.conf`, then a reload of `ssh` | `ssh_password_login`: `enabled` | `disabled` (the same file with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`) |
| `default-account-unlocked.toml` | Account `guest` with the run's random password | `account_state guest`: `unlocked` | `absent` |
| `management-port-public.toml` | A TCP listener on `0.0.0.0:8080` (a systemd service running `python3 -m http.server`), no firewall rules | `listening 8080`: `non-local firewall=allowed` | `not-listening` |
| `package-below-fixed.toml` | `apt-get install <planted_package>=<planted_version>`, below the version of the security pocket, then `apt-mark hold` | `package_version <name>`: `<planted_version>` | `<fixed_version>` (`apt-get install <planted_package>=<fixed_version>`) |

[⚠️ UNVERIFIED] The planted package: a package not in the cloud images that has a security update after the release on both Debian 13 and Ubuntu 24.04, with the release version still installable from the release pocket. Chosen during exec, with both versions recorded in the range facts section and in `range/README.md`.

## Test plan

On the range host, from a copy of the branch's `range/` and `helper/`:

*   `range/up.sh` exits 0 and prints four machines ready. `pgrep -u seawall-range -c qemu-kvm` is 4, and `ss -Hltn` shows the four forwards on `127.0.0.1` only.
*   For each machine, over SSH with the run's read key and its pinned host key, as `seawall-read`: `helper_checksum` equals `sha256sum helper/seawall-helper`, and the four facts of the table give the planted or the clean value. As `seawall-write`, `apply x` reaches the helper and gets exit 64 ("mode not implemented").
*   A connection with a host key other than the pinned one is refused (`StrictHostKeyChecking=yes` with an empty `known_hosts`).
*   `free -m` during the run: the range uses at most about 4.5 GiB. `du -sh <dir>` after the run gives the disk use.
*   `range/down.sh` exits 0. Afterwards no `qemu-kvm` of the user runs, the forward ports are free and `<dir>/run/` is gone. A second `down.sh` exits 0.
*   Failure paths, each ending with no `qemu-kvm` of the user: `up.sh` with a wrong SHA-256 in a copy of `machines.toml` exits 1 before any start. `up.sh` while a forward port is taken exits 1 before any start. `up.sh` with `SEAWALL_RANGE_TIMEOUT=5` exits 1 and stops the machines it started. `kill -TERM` of a running `up.sh` stops them too.
*   `up.sh` a second time without `down.sh` exits 1 (pid files of a previous run) and starts nothing.
*   `up.sh` with `SEAWALL_RANGE_LIFETIME=900` exits 0. 900 seconds after the start, no `qemu-kvm` of the user runs. `down.sh` then exits 0.

## Range facts for docs/m0-answers.md

To fill during exec.

## Pre-review exclusions

*   `docs/m0-answers.md` is not in this task's file list. The range facts go into this checklist for the task that writes it, as M0-F did with the fact commands.
*   The range tests themselves, `.github/workflows/integration.yml` and `scripts/check-integration.sh` belong to the task that adds the first range test ("The integration check" in AGENTS.md). `scripts/check.sh` does not run `up.sh`: it needs hardware virtualization.
*   The `checks-library/` files are M1. This task plants the weaknesses that they will detect and names the planted package.
*   The tool's own keys from `seawall init` (`crates/cli/`) do not exist yet. The range uses per-run test keys. A later task can install the tool's keys instead.
*   Health checks (`tcp_connect`, M2) need a forward of port 8080. Not added until the task that needs it.
*   Debian 13 and Ubuntu 24.04 are a design decision (rule 20). The image builds are pins under rule 20.

Spec review: required

## Handoff

*   Step done: triage of spec review round 1 (2 P1, 6 P2, all fixed in the checklist).
*   Head: the commit "docs: triage of spec review round 1 of TEST-2320".
*   Next step: spec review round 2.
*   Files to read: docs/tasks/test-2320/egm_lite_checklist.md, docs/tasks/test-2320/spec-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable. Risk accepted and opaque-box empirical test strictly scheduled.
