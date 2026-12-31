# The test range

The range is twelve virtual machines that the range tests check and fix like any target. Each machine has the helper and both Seawall accounts installed, as [helper/install.md](../helper/install.md) says. Debian 13, Debian 12, Ubuntu 24.04 LTS and Ubuntu 22.04 LTS have three machines each. Each machine has a role, the key `role` in `machines.toml`:

*   `planted`: the machine has every planted weakness of "What is planted where".
*   `clean`: the machine has none of them.
*   `default`: the machine stays as its cloud image boots, with only the steps of [helper/install.md](../helper/install.md) and the guest agent added. "The default role" lists what differs from the stock image.

The tests of domain assessment have a range of containers of their own, in [domain/](domain/README.md).

Each distribution has one machine of each role. The design is in [docs/designs/seawall.md](../docs/designs/seawall.md), "Test range".

| Machine | Distribution | Role | Forwards |
| --- | --- | --- | --- |
| `debian-planted` | Debian 13 | `planted` | `127.0.0.1:2201`, and `127.0.0.2:2201` and `127.0.0.2:8080` |
| `debian-clean` | Debian 13 | `clean` | `127.0.0.1:2202` |
| `ubuntu-planted` | Ubuntu 24.04 | `planted` | `127.0.0.1:2203`, and `127.0.0.3:2203` and `127.0.0.3:8080` |
| `ubuntu-clean` | Ubuntu 24.04 | `clean` | `127.0.0.1:2204` |
| `debian-default` | Debian 13 | `default` | `127.0.0.1:2205` |
| `ubuntu-default` | Ubuntu 24.04 | `default` | `127.0.0.1:2206` |
| `debian12-planted` | Debian 12 | `planted` | `127.0.0.1:2207`, and `127.0.0.4:2207` and `127.0.0.4:8080` |
| `debian12-clean` | Debian 12 | `clean` | `127.0.0.1:2208` |
| `debian12-default` | Debian 12 | `default` | `127.0.0.1:2209` |
| `ubuntu2204-planted` | Ubuntu 22.04 | `planted` | `127.0.0.1:2210`, and `127.0.0.5:2210` and `127.0.0.5:8080` |
| `ubuntu2204-clean` | Ubuntu 22.04 | `clean` | `127.0.0.1:2211` |
| `ubuntu2204-default` | Ubuntu 22.04 | `default` | `127.0.0.1:2212` |

Each forward on `127.0.0.1` goes to port 22 of its machine. Each planted machine also has a loopback address of its own on the range host, the key `address` in `machines.toml`. That address has two more forwards: the SSH port to port 22, and port 8080 to the planted listener on port 8080. The health check `tcp_connect` of the fix cases connects to port 8080 of the target's host, so it needs those forwards. Each planted machine needs an address of its own, because all of them forward port 8080.

The files:

*   `machines.toml`: the cloud images, the planted package and the machines. Each machine has a distribution and a role, and each planted machine has an address. The header comment lists the keys of a machine. "How a machine is provisioned" describes the optional keys `second_disk` and `boot_kernel`, and "Move a pin" describes the keys of an image. The advisory pins of an image are for `seawall-library advisories-fixture` ([crates/library-tool](../crates/library-tool/README.md)), which writes a fixed set of advisory data. No case of the range test reads that data (not built yet).
*   `plants.toml`: the plants of "What is planted where" in the check library's format, for each check and distribution, and the variants `dpkg-unreadable`, `ufw-allow-ssh`, `two-managers`, `no-cron-allow`, `os-release-old`, `pam-modules-off`, `two-time-daemons`, `one-file-system` and `no-audit`. `seawall-library plants` ([crates/library-tool](../crates/library-tool/README.md)) writes them as the plant script of a machine, and `provision.sh` runs that script.
*   `up.sh` and `down.sh`: start and stop the range, a part of it, or one machine.
*   The range test `seawall-range-test` is not in this folder. It is the crate [crates/range-test](../crates/range-test/README.md), and "The range test" describes it.
*   `package-lists.sh`: gets the apt package lists of a release at the dated snapshot, once for all machines of the release. `up.sh` runs it.
*   `prepared.sh`: the functions of `up.sh` for the prepared disks, which "Prepared disks" describes.
*   `provision.sh`: the script that provisions a machine from inside, at its first boot.
*   `scope.toml`: the test scope file, one target for each machine.

## The range host

The range runs on a Linux host with hardware virtualization. The account that runs the range needs no root and no sudo. Only the witness needs root on its host ("The witness").

*   `/dev/kvm` readable and writable for that account, for example through the `kvm` group.
*   QEMU: `/usr/libexec/qemu-kvm` (RHEL and its rebuilds) or `qemu-system-x86_64` on `PATH`, with `qemu-img`.
*   The UEFI firmware `/usr/share/edk2/ovmf/OVMF_CODE.fd` and `OVMF_VARS.fd`, the paths on RHEL and its rebuilds. On another distribution, set `SEAWALL_RANGE_OVMF_CODE` and `SEAWALL_RANGE_OVMF_VARS` to its paths, for example `/usr/share/OVMF/OVMF_CODE_4M.fd` and `/usr/share/OVMF/OVMF_VARS_4M.fd` from Ubuntu's `ovmf` package.
*   `mkfs.vfat` and `mcopy` (dosfstools and mtools), `ssh`, `ssh-keygen`, `curl`, `sha256sum`, `ss`, `setsid`, `timeout` and `base64`.
*   `cargo` from rustup, which installs the toolchain and the musl targets of `rust-toolchain.toml`, so that `up.sh` can build the helper and write the plant scripts. With both `SEAWALL_RANGE_HELPER` and `SEAWALL_RANGE_PLANTS`, `up.sh` builds nothing and needs no `cargo`. A variant start installs the run's copy of the helper, so it needs `cargo` only without `SEAWALL_RANGE_PLANTS`. `--variant-end` reuses the run's plant scripts and never needs `cargo`.
*   12 vCPUs and about 13 GiB of free memory for the whole range: each machine has 1 vCPU and 1 GiB. A start of two distributions needs half of that. Right after the start, the QEMU processes of six machines used about 5.6 GiB.
*   About 10 GB of disk in the range folder: 2 GB for the four images and about 7.3 GB for the twelve machines of a run. A planted machine used 1.1 to 1.3 GB right after its start, and another machine 0.2 to 0.5 GB. Each machine's disk is a qcow2 overlay of at most 8 GiB on its image, so it can grow. Each clean and planted machine also has a second disk, a sparse file of at most 4 GiB. The measured sizes are from before that disk.

The firmware `ovmf` 2025.11 of Ubuntu has a fault that can stop a machine at a restart. At its start, the firmware reads the page count of a memory map at `0x812008` and the number of processors at `0x8120c0`. RAM keeps its content over a reset, so the firmware can find old data of Linux there. It then hangs before it writes anything to the console ([Ubuntu bug 2175541](https://bugs.launchpad.net/ubuntu/+source/edk2/+bug/2175541)). So `up.sh` gives each machine two QEMU devices of the type `loader`, which write zero to both values at each reset.

QEMU of RHEL and its rebuilds has no device `loader`. `up.sh` then prints a line on standard error and starts the machines without the two devices. A firmware from edk2-stable202602 or later has the fix and does not need them.

The owner's range host is the owner's homelab node, reached over SSH. Its address, host name, SSH user and range folder are in no tracked file of this repository. The owner keeps them in the environment or in `range/local.env`, as "Local settings" says. The range folder there is outside the home folder, which has little free space. The node also runs production services, so every test ends with `down.sh`.

## Local settings

The range folder, the range host and its SSH user come from the environment, never from a tracked file. Set them in the shell, or put them in `range/local.env`, one `NAME=value` line each, with no quotes. `.gitignore` lists `range/local.env`, so it stays out of the repository:

```sh
SEAWALL_RANGE_DIR=<range dir>
SEAWALL_RANGE_HOST=<range host>
SEAWALL_RANGE_USER=<range user>
```

*   `up.sh` and `down.sh` read only `SEAWALL_RANGE_DIR`: from the environment, or else from its line in the `range/local.env` next to them on the range host. Without it, both refuse to start.
*   The scripts run on the range host, so they need no host and no user. `SEAWALL_RANGE_HOST` and `SEAWALL_RANGE_USER` are for the commands that run on the tool's machine, such as the tunnel of "Reach the machines". Load them there with `. range/local.env`.

## Run the range

The scripts run on the range host, from a clone of this repository, because `up.sh` builds the helper and writes the plant scripts from its source. With `SEAWALL_RANGE_HELPER` and `SEAWALL_RANGE_PLANTS`, a copy of the `range/` and `helper/` folders in one folder is enough, for example made with `tar` over SSH. `SEAWALL_RANGE_PLANTS` then names a copy of [crates/library-tool/tests/expected/](../crates/library-tool/tests/expected/), which holds the plant script of each machine and each variant of the committed `machines.toml`. Run the scripts from there:

```sh
range/up.sh
# ... the tests ...
range/down.sh
```

`up.sh` takes one of these forms:

| Form | What it does |
| --- | --- |
| `up.sh` | Starts every machine of `machines.toml`. |
| `up.sh --distribution <d>[,<d>...]` | Starts the machines of the distributions in a comma-separated list, such as `debian-13` or `debian-12,ubuntu-22.04`. Each entry is a value of `distribution` with a `-` for its blank. The run's `scope.toml` lists only those machines, so run `seawall-range-test` with the same `--distribution` on it. |
| `up.sh [--distribution <d>[,<d>...]] --planted` | Starts only the `planted` machines, of the listed distributions or of all. On it, run `seawall-range-test` with the same `--distribution` and with `--cases` for cases that need no other machine, such as `firewall-persist,firewall-reload-idle,by-hand`. |
| `up.sh --fetch [--distribution <d>[,<d>...]] [--planted]` | Downloads the images that the same start without `--fetch` needs, checks them, and starts nothing. A start from prepared disks needs these images too, because a prepared disk has only what differs from its image. It gets no package list. It needs no helper, so `scripts/check-integration.sh` runs it while the helper builds. |
| `up.sh --machine <name>` | Starts one machine of `machines.toml`, such as `debian-default`. `seawall-range-test` has no option for a range of one machine. |
| `up.sh --drift` | Starts the `default` machines from the newest daily images, with the current package archive. "The drift images" describes it. |
| `up.sh --prepare [--distribution <d>[,<d>...]]` | Makes the prepared disks of the machines in `<dir>/prepared/`, and leaves no machine running. "Prepared disks" describes it. |
| `up.sh --prepared-key [--distribution <d>[,<d>...]]` | Prints one digest of everything that can change these disks. It needs QEMU and the firmware, but no `/dev/kvm`. |
| `up.sh --variant <name> <dir>/run` | Restarts each planted machine of the running range whose distribution has a plant of the variant in `plants.toml`, with the variant's plant script. |
| `up.sh --variant-end <dir>/run` | Restarts each machine that runs a variant with its base plant script. With no variant running, it prints a line and exits 0. |

Any other form prints the usage and exits 2. So does a list with an empty or repeated entry, or with a distribution that no machine has. The name of a machine that `machines.toml` lacks does the same. A run that uses the variant `dpkg-unreadable`:

```sh
range/up.sh
range/up.sh --variant dpkg-unreadable <dir>/run
# ... each check that reads package_version on each planted machine, except ssh-x11-forwarding-off and boot-auto-security-updates, is check_failed with read_failed ...
range/up.sh --variant-end <dir>/run
range/down.sh
```

`up.sh` refuses to start, with a one-line reason and exit 1, in these cases. It checks the arguments and `machines.toml` before it looks at the host, so these refusals come first:

*   A machine of `machines.toml` lacks one of `name`, `image`, `distribution`, `role` and `ssh_port`. Or it has a value of the wrong form, or a key that is not one of these or `address`, `second_disk` and `boot_kernel`. `role` is `default`, `clean` or `planted`. `second_disk` is `true` or `false`. `boot_kernel` is a kernel release in the form of `uname -r`.
*   An `[image.<name>]` table of `machines.toml` has an unknown key, such as a misspelled one. The line names the image and the key.
*   A `[drift.<image>]` table has an unknown key, or `machines.toml` has no image of that name. With `--drift`, each image of a `default` machine needs a drift table with all three keys, and each URL must be `https`.
*   `--variant` or `--variant-end` names a folder that is not `<dir>/run` of a running range.
*   `--variant` while a variant runs, or with a variant that no planted machine of the run can take.
*   `SEAWALL_RANGE_DIR` is not set.
*   `SEAWALL_RANGE_PLANTS` is set but is not an absolute path to a folder.
*   An address in `machines.toml` is not `127.0.0.<n>` with n from 2 to 254, or two machines have the same address.
*   The socket path of a machine's admin channel, `<dir>/run/<name>.qga`, is longer than the 107 bytes of a Unix socket path. Use a shorter `SEAWALL_RANGE_DIR`.

These refusals follow:

*   A tool or `/dev/kvm` is missing.
*   The `codename` of an image has another character than a lower-case letter.
*   `SEAWALL_RANGE_HELPER` is not an absolute path to a readable regular file, or the helper build fails.
*   A plant script is missing, empty or does not start with `#!/bin/sh`: `SEAWALL_RANGE_PLANTS` has no `<name>.sh` or `<name>.<variant>.sh` for a machine, or `seawall-library plants` fails.
*   `helper/SHA256SUMS` is missing. The line names the command that writes it.
*   The SHA-256 of the helper binary is not the `seawall-helper-x86_64` line of `helper/SHA256SUMS`. The line names both: `up.sh: the helper <path> has SHA-256 <hex>, helper/SHA256SUMS says <hex>`.
*   A forward port is in use. For the forwards of a planted machine's address, that means a listener on that address or on a wildcard address.
*   `<dir>/run/` exists from an earlier run, or `<dir>/run.lock` exists.

Otherwise it downloads each image once to `<dir>/images/` and checks its SHA-256. It makes `<dir>/run/` under the lock `<dir>/run.lock`, an empty file that it removes at once. Of two starts at the same time, only one goes on. It writes the keys, the plant scripts and the cloud-init data of the run to `<dir>/run/`. It gets the package lists of each release into `<dir>/package-lists/`, as "The package lists" says. Then it starts the machines and waits until each answers `helper_checksum` with the `seawall-helper-x86_64` line of `helper/SHA256SUMS`. It exits 0 when all of them are ready. On any failure after it created `<dir>/run/`, and on `HUP`, `INT` or `TERM`, it runs `down.sh` and exits 1.

A variant start gets every plant script it needs before it stops a machine. Then, for each machine, it runs `down.sh --machine <name>` and starts the machine again. The machine gets a fresh disk, a fresh copy of the UEFI variables and a new seed with a new instance id. So cloud-init and `provision.sh` run again. The new seed gets the package lists that are in `<dir>/package-lists/`, and `up.sh` downloads none, except when a machine of the run started from a prepared disk. The host key, the keys and the helper stay those of the run: `up.sh` checks the run's copy of the helper against `helper/SHA256SUMS` again. On any failure after the first machine stopped, `down.sh` stops the whole range.

For each ready machine, `up.sh` prints how long its start took and the seconds of each step. The first step, `boot`, is the time from the start of the machine until `provision.sh` starts. It includes the firmware and the boot loader. The script marks the start of each later step on the serial console:

```text
up.sh: <name> ready
up.sh: <name> took <n> seconds: boot <n> s, package-lists <n> s, packages <n> s, accounts <n> s, plant-packages <n> s, plants <n> s, plant-install <n> s, plant-settings <n> s, plant-check <n> s, clock <n> s, helper <n> s
```

The parts `plant-install`, `plant-settings` and `plant-check` belong to `plants.sh`, as the step `plants` before them does. A `default` machine does not have them.

In the step `clock`, a machine on which systemd-timesyncd runs waits until a time server has set its clock, at most 120 seconds. If no time server answers in that time, the start fails, and the output names UDP port 123. The step runs on each clean and default machine, and on a planted machine with the variant `two-time-daemons`. Any other planted machine runs no time daemon and has no such step.

When the time limit `SEAWALL_RANGE_TIMEOUT` ends the start, each machine that is not ready gets a line that names its slowest step:

```text
up.sh: <name> not ready, the slowest step is <step> (<n> seconds, still running): <the steps>
```

When a provision script fails, the message names the step in which it failed. In both cases, `up.sh` also prints the last 20 lines that the script wrote to the console of the machine, up to 5 lines after the failure. With `--prepare`, the other machines go on after a failure, so one run prints the reason for each machine. After a reboot into a `boot_kernel`, the script writes to the journal of the machine instead. After a full start, a table lists each machine with its port. `MEMORY_MIB` is the resident memory of its QEMU process, and `DISK_MIB` is the disk space of its files in `<dir>/run/`. A value that `up.sh` cannot read is `-`.

`down.sh` stops every machine of the run, copies the console and QEMU logs to `<dir>/logs/` and deletes `<dir>/run/`. It deletes the file `owner` last, so a deletion that is cut short leaves that file. The images, the package lists and the logs stay. It exits 0 when nothing of the range runs any more, also when there was nothing to stop, so it can run twice. `down.sh --machine <name>` stops only that machine, removes its pid files and keeps `<dir>/run/` with every log.

A start that was killed can leave `<dir>/run.lock` behind. The next `up.sh` then stops and names the file. If no other start is running, remove the file and run `up.sh` again. `down.sh` does not remove it.

The variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SEAWALL_RANGE_DIR` | None: required | The range folder `<dir>` for the images, the run and the logs. Both scripts read it, from the environment or from `range/local.env`. |
| `SEAWALL_RANGE_TIMEOUT` | `1200` | The seconds that `up.sh` waits for all the machines it started. |
| `SEAWALL_RANGE_PREPARED` | `false` | Whether a full start uses the prepared disks: `true`, `require` or `false`. "Prepared disks" describes it. |
| `SEAWALL_RANGE_LIFETIME` | `4h` | A fallback limit, in the form of `timeout(1)`: each machine stops after it, even without `down.sh`. |
| `SEAWALL_RANGE_MACHINES` | `range/machines.toml` | The machines file, for a test with a changed copy. |
| `SEAWALL_RANGE_OVMF_CODE` | `/usr/share/edk2/ovmf/OVMF_CODE.fd` | The UEFI firmware code. |
| `SEAWALL_RANGE_OVMF_VARS` | `/usr/share/edk2/ovmf/OVMF_VARS.fd` | The UEFI variable store, which each machine copies. |
| `SEAWALL_RANGE_HELPER` | None: `up.sh` builds the helper | The absolute path of an amd64 helper binary to install on the machines. Without it, `up.sh` runs `cargo run --locked -p xtask -- helper-build` from the repository root and installs `target/helper/seawall-helper-x86_64`. The command also writes `helper/SHA256SUMS`. Either binary must match the `seawall-helper-x86_64` line of `helper/SHA256SUMS`. |
| `SEAWALL_RANGE_PLANTS` | None: `up.sh` runs `seawall-library plants` | The absolute path of a folder of plant scripts, `<name>.sh` and `<name>.<variant>.sh`, as `seawall-library plants` writes them. Without it, `up.sh` runs `cargo run --locked -p library-tool -- plants <name> [<variant>]` from the repository root, with `SEAWALL_RANGE_MACHINES` passed on. |
| `SEAWALL_RANGE_OWNER` | None | A token that a full start writes to `<dir>/run/owner`. `scripts/check-integration.sh` sets it and stops only a range that holds its token. |

The numbers of the `integration` run of 2026-12-23, on two GitHub-hosted runners with six machines each. In that run, `boot` was counted from the start of the kernel, without the firmware and the boot loader:

| Machine | Start | `boot` | `package-lists` | `packages` | `plant-packages` | `plants` | `MEMORY_MIB` | `DISK_MIB` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `debian-planted` | 206 s | 20 s | 3 s | 8 s | 4 s | 162 s | 1087 | 1234 |
| `debian-clean` | 68 s | 22 s | 3 s | 9 s | 1 s | 23 s | 724 | 237 |
| `debian-default` | 44 s | 21 s | 3 s | 10 s | 0 s | 0 s | 725 | 214 |
| `ubuntu-planted` | 271 s | 30 s | 11 s | 13 s | 6 s | 202 s | 1083 | 1009 |
| `ubuntu-clean` | 100 s | 34 s | 11 s | 13 s | 1 s | 33 s | 992 | 419 |
| `ubuntu-default` | 80 s | 39 s | 9 s | 12 s | 0 s | 0 s | 1081 | 444 |
| `debian12-planted` | 185 s | 12 s | 4 s | 9 s | 3 s | 148 s | 1087 | 1065 |
| `debian12-clean` | 49 s | 13 s | 3 s | 9 s | 1 s | 16 s | 676 | 180 |
| `debian12-default` | 36 s | 15 s | 2 s | 9 s | 0 s | 0 s | 688 | 179 |
| `ubuntu2204-planted` | 234 s | 35 s | 9 s | 11 s | 4 s | 165 s | 1088 | 1103 |
| `ubuntu2204-clean` | 79 s | 33 s | 10 s | 8 s | 2 s | 19 s | 1044 | 421 |
| `ubuntu2204-default` | 57 s | 30 s | 8 s | 10 s | 0 s | 0 s | 1087 | 476 |

That run is from before `plants.sh` installed its packages in one call, and before it marked its parts `plant-install`, `plant-settings` and `plant-check`. The steps `accounts` and `helper` took at most 1 second each. The planted machines take longer because they install 100 to 200 packages for the area `services`. `up.sh` took 320 seconds for Debian 13 and Ubuntu 24.04, and 295 seconds for Debian 12 and Ubuntu 22.04. That includes about 15 seconds for the helper build and 20 to 28 seconds for the download of two images. The times vary from run to run.

### Prepared disks

A full start installs every package and plants every weakness, which is most of its time. A prepared disk holds a machine after that work. A start puts an overlay on the disk and boots it. `up.sh --prepare` makes the disks, with the same `provision.sh` as a full start:

```sh
range/up.sh --prepare --distribution debian-13
SEAWALL_RANGE_PREPARED=true range/up.sh --distribution debian-13
```

`SEAWALL_RANGE_PREPARED` has one of these values:

*   Unset, empty or `false`: every machine gets the full setup.
*   `true`: a machine starts from its prepared disk. When the disk is missing, damaged or has another key, the machine gets the full setup, and `up.sh` prints a line with the reason.
*   `require`: `up.sh` fails when a machine cannot start from its prepared disk.

With `SEAWALL_CHECK_ALL=true`, as in the daily run and a release, every machine gets the full setup. The same holds for `--drift` and for a machine with a variant. `--variant-end` uses the prepared disk again when the machine started from it.

**The key.** Each disk has a key, a digest of everything that can change it. The function `prepared_inputs` of `prepared.sh` lists it all: the machine, `machines.toml` with the checksums of the images and the date of the packages, the plant script, `up.sh`, `prepared.sh`, `provision.sh`, `package-lists.sh`, the units and drop-ins of the helper, the version of QEMU and the firmware. A start makes the key again and compares it with the stored one. It also checks the SHA-256 of each disk. `scripts/tests/test_range_prepared.sh` fails when a file goes to a machine of `--prepare` and is not in the list.

**What is not on a disk.** The disk has no helper, no key of a run and no approvers file. Before the machine shuts down, the step `seal` of `provision.sh` removes the host key, the keys of bind9, ssl-cert and Samba, the id of the machine, its journal and the seeds of random numbers. It does so in the whole of each file system of both disks. A plant copies a folder such as `/var/log` to the second disk and mounts the copy over the old one, so the old copy is still on a disk. The seal reads each file system through a second mount, which shows these copies too. It replaces the id of the machine in the logs that name it. It fails when a private key is left outside `/usr`, or in `/usr/local`.

A deleted file can stay on a disk as a free block. So the seal writes a marker with the host key to each file system and deletes it, clears the journal of ext4, and gives the free blocks back with `fstrim`. A freed block that is smaller than a cluster of the disk file keeps its text: QEMU gives the cluster size to the machine as the discard granularity, so `fstrim` of ext4 skips the block, and QEMU ignores a smaller discard. So the root disk of `--prepare` has clusters of 4 KiB, the size of a block of ext4, and not the 64 KiB of the default. The file system of the boot files can have smaller blocks, so the seal fills its free space with zeros first. Linux refuses a write to vfat whose page of 4096 bytes does not fit, so a second file with writes of 512 bytes takes the last clusters. The seal fails when `df` still shows a free block. It stops `syslog.socket` before rsyslog, because the socket starts rsyslog again. A failure of one of these steps fails the seal. Then `up.sh` looks for the host key and the id of the machine in the whole content of both disks, also in blocks that no file uses, and stores them only when it finds nothing. It scans every disk of the set and prints a line for each. With one bad disk, it stores no disk of the set and fails. For a bad disk, it names the kind, which is the machine id or a part of the host key, and the byte on the disk. With `sfdisk` and `debugfs` it also names the file, or says that the block belongs to no file. It never prints the text that it found: in the path of a file, `<id>` stands for the id of the machine. Three values of the setup stay, and none of them gives access to anything: the hash of a random password of slapd that nobody knows, the engine id of snmpd and the initiator name of iSCSI.

**What a start does.** The unit `seawall-range-identity.service` writes the host key of the run and makes the keys of bind9 and ssl-cert, before the services that read them start. After the boot, the unit `seawall-range-start.service` runs `provision.sh start`. It installs the public keys and sets again what a boot changes:

*   The modules that a plant loaded, and the `sysctl` values that a plant set in the running kernel, in the order of the plant script.
*   rsyslog. After a full setup it runs without the settings of the plants, because it started before them. A boot loads these settings, and does not start an rsyslog that a plant turned off. Such an rsyslog has no alias `syslog.service`, which `syslog.socket` needs after a boot, so the script enables rsyslog while it starts it.
*   The owners and modes of files. auditd and systemd-tmpfiles set some of them at a boot, such as those of `/var/log` and `/var/log/audit`.
*   The planted unit `seawall-range-restart.service`. Its restart counter starts at zero, so the script waits for 6 restarts.
*   The state of the clock. The step `clock` waits for a time server, as in a full setup.

Then the script removes both units, and installs the approvers file and the helper as in a full setup. These differences stay: the uptime and the journal start at this boot, and settings that a full setup has only written are in effect, such as those of journald and the `crashkernel` memory of kdump.

A start from a prepared disk has the steps `boot`, `identity`, `settle`, `keys`, `runtime`, `clock` and `helper`. In the step `settle`, the script waits for the end of the boot.

**The store of the workflows.** [range-disks.yml](../.github/workflows/range-disks.yml) makes the disks on `main`, runs every case of the range test on machines that start from them, and saves the disks in the cache of GitHub Actions. An entry has the disks of the six machines of two distributions. The workflow then reads the entry back, checks each disk, and prints the compressed sizes in the summary of the run. The expected size of all twelve machines is about 2.5 GB: about 400 MB for a planted machine, 150 MB for a clean one and 80 MB for a default one. These numbers are estimates.

The legs of a pull request and of the merge queue get the entry and set `SEAWALL_RANGE_PREPARED=true`. A pull request can store an entry with any content and the same name in its own ref, and GitHub looks there before `main`. So no leg trusts the cache. Each successful run of `range-disks.yml` on `main` has a record, a small artifact whose name holds the digest of the inputs, the entry in the cache and the SHA-256 of its archive. A later run makes no new disks when the digest has such a record and the cache still has the entry. An entry without a record was perhaps never tested, so the workflow makes and tests the disks again under a new name. Only a run can give itself an artifact. The job `plan` reads these names from the runs of `main` and hands them to the legs. A leg keeps the archive packed and unpacks it only when its SHA-256 is one of them, because an archive can write to any path. In every other case, the machines get the full setup, and the run shows a warning. [scripts/range-disks.sh](../scripts/range-disks.sh) has these steps.

A machine that does not start from a disk that fits fails the start. It gets no second try with the full setup: every case passed on the disk before it was stored, so the failure can come from the change, and a second try hides it. The message of `up.sh` says that the machine started from its prepared disk.

A change to an input gives another key, so its pull request runs the full setup. After the merge, the next run of the workflow on `main` makes the new disks. To turn the prepared disks off, delete the cache entries whose names start with `range-disks-` and disable the workflow.

### The package lists

The snapshot archives that pin the package versions can be slow. A machine needs up to 26 MB of package lists before it installs a package. So `up.sh` gets the lists once for each release. It runs `package-lists.sh` for each image that has the key `codename`, and copies the lists to the seed of each machine:

*   The signed file `InRelease` of each suite comes from the snapshot archive. It names each list by its SHA-256.
*   Each list comes from the distribution's normal archive first and from the snapshot archive second. The script checks its SHA-256, so the normal archive can give only the list of the snapshot.
*   A later start checks the files that it has. When the `InRelease` of a suite is whole and each list has the right SHA-256, it downloads nothing for that suite. Otherwise it gets the `InRelease` and each missing or wrong list again.
*   All downloads of a start end within 300 seconds. Each release gets an equal share of the time that is left. So one slow archive leaves time for the other releases. A list that is missing after that comes from the snapshot archive, on each machine that needs it.

The script prints one line for each release:

```text
package-lists.sh: <distribution> <codename>: <n> of <m> lists, <k> kept, <s> seconds
```

A missing or damaged list makes a start slower and never changes a package version. `apt` in the machine checks the signature of `InRelease` and the SHA-256 of each list and package, as "How a machine is provisioned" says.

A kept `InRelease` can be damaged while `package-lists.sh` still reports every list as kept. In the output of `up.sh`, the only sign is a slow step `package-lists` on every machine of that release, at each start. A slow archive gives the same sign. To find the cause:

1.  Open the console log of the slow start of one of these machines. `<dir>/run/<name>.console-file` names the file of the last start. After `down.sh`, the file is in `<dir>/logs/`. The log of a restarted machine has a longer name than `<name>.console`, such as `<name>.<variant>.console`.
2.  In the step `package-lists`, look for the line `provision.sh: an apt call failed, now with the snapshot archive alone`. The error of `apt` stands before it. An archive that is slow but answers does not give this line.
3.  If the line is there, run `range/down.sh`. Then delete the folder of that release, which "What a run leaves in the range folder" names. The next start gets its files again.

### The drift images

`up.sh --drift` starts only the `default` machines, each from the newest daily build of its image. So a changed default of a distribution shows before a pin brings it. Each table `[drift.<image>]` of `machines.toml` has these keys:

| Key | Meaning |
| --- | --- |
| `url` | The image file |
| `sums_url` | The checksum file that the distribution publishes for the build |
| `build_url` | The file with the id of the build |

`up.sh` downloads all three over HTTPS and boots only an image that matches its published checksum. It needs `sha512sum` for the checksums of Debian. A new build can replace the files between two downloads. If the image does not match, `up.sh` gets all three files again, at most three times in all. Without a checksum file, it stops before any machine runs. For each image, it prints this line:

```text
up.sh: the drift image <image> is build <id>, checksum <first 12 digits>
```

The id is `unknown` when `up.sh` cannot read it from the file of the build.

The machines have no package snapshot and no package lists on the seed. `provision.sh` installs its packages from the normal archives of the distribution, at their newest versions.

To compare the machines with the expected files, run one case of the range test:

```sh
range/up.sh --drift
cargo run --locked --release -p range-test -- --run <dir>/run --case default-expected
range/down.sh
```

The workflow [drift.yml](../.github/workflows/drift.yml) does this once a week. A difference opens an issue ([CONTRIBUTING.md](../CONTRIBUTING.md), "Scheduled jobs").

### What a run leaves in the range folder

*   `<dir>/images/<image>-<first 12 digits of the checksum>.qcow2`: an image. Each daily build of `up.sh --drift` adds a file, and nothing deletes the old ones. You can delete a file when no range runs. The next start that needs it downloads it again.

*   `<dir>/package-lists/<distribution>-<codename>-<snapshot>/`: the package lists of a release at one snapshot, up to 26 MB for Ubuntu and about 10 MB for Debian. You can delete the folder when no range runs. The next start gets the lists again.
*   `<dir>/prepared/<name>.qcow2`, `<name>.disk2.qcow2` and `<name>.manifest`: a prepared disk, the second disk of the machine, and the key with both checksums. The disk has only what differs from the image, so it needs the file in `<dir>/images/`. You can delete the folder when no range runs.
*   `<dir>/run/<name>.prepared`: an empty file, when the machine started from its prepared disk.
*   `<dir>/run/scope.toml`: the scope file of this run, with the targets of the started machines only and the host key of each filled in.
*   `<dir>/run/owner`: the value of `SEAWALL_RANGE_OWNER`, when it was set at the start.
*   `<dir>/run/machines`: the names of the started machines, one per line, which a variant start reads.
*   `<dir>/run/seawall-helper`: a copy of the helper binary that `up.sh` checked, which a variant start installs again.
*   `<dir>/run/<name>.plants.sh` and `<dir>/run/<name>.<variant>.plants.sh`: the plant scripts of a machine. Each goes on the machine's seed as `plants.sh`.
*   `<dir>/run/read_key` and `<dir>/run/write_key`: the run's private keys for `seawall-read` and `seawall-write`, mode 0600. They exist only for the run, and never go into the repository.
*   `<dir>/run/approver_ed25519` and `<dir>/run/approver_ed25519.pub`: the range's test approver key, with no passphrase, mode 0600. Its key id is `range-approver`.
*   `<dir>/run/approvers`: the approvers file of the tool's side, one line `range-approver <user> ssh-ed25519 <base64 public key>`, where `<user>` is the account that ran `up.sh`.
*   `<dir>/run/approvers.target`: the approvers file of the targets, one line `range-approver ssh-ed25519 <base64 public key> range-approver`. Each machine gets it as `/etc/seawall-target/approvers`.
*   `<dir>/run/known_hosts`: the host keys of the run, one line for each forward on `127.0.0.1`.
*   `<dir>/run/<name>.qga`: the Unix socket of a machine's admin channel, which "The admin channel" describes.
*   `<dir>/run/<name>.qmp`: the Unix socket where the QEMU process of a machine answers the QEMU Machine Protocol (QMP). `seawall-range-test` reads the state of a machine through it after a failure, as [crates/range-test/README.md](../crates/range-test/README.md) says under "The fix cases".
*   `<dir>/run/<name>.console`: the serial console of a machine. Read it during a run to follow cloud-init and the provision script. The script writes the line `seawall-range: step <name> <epoch seconds> <uptime seconds>` at the start of each step. It ends with the line `seawall-range: provision done` or `seawall-range: provision failed`. A machine restarted with a variant writes `<name>.<variant>.console` and `<name>.<variant>.qemu.log`, and one restarted by `--variant-end` writes `<name>.base.console` and `<name>.base.qemu.log`. When a log of that name exists from an earlier start, the new name also gets a number, such as `<name>.<variant>.2.console` or `<name>.base.3.qemu.log`. `<name>.console-file` names the console file of the last start.
*   `<dir>/run/<name>.started`: the time of the machine's last start, in seconds since 1970.
*   `<dir>/run/<name>.variant`: the name of the variant that a machine runs, while it runs one.
*   `<dir>/logs/<name>.console` and `<dir>/logs/<name>.qemu.log`: the same logs, the variant ones among them, after a failed `up.sh` or after `down.sh`.

`<dir>/run/` holds secrets while the range runs. These files hold them:

*   `read_key`, `write_key` and `approver_ed25519`: the private keys of the run.
*   `<name>.host_key`: the private host key of a machine.
*   `<name>.user-data`: copies of the private host key and of `<name>.provision.env`.
*   `<name>.seed.img`: a copy of `<name>.user-data`, of the helper binary and of the plant script.

`down.sh` deletes the folder. Never commit it. The range folder is outside the repository.

The `integration` job sets `SEAWALL_RANGE_DIR` to `$RUNNER_TEMP/seawall-range`. On the range host, the folder comes from the environment or `range/local.env`. So `.gitignore` has no entry for it. Keep the range folder outside every clone of this repository.

## Reach the machines

Each machine listens on the loopback of the range host only, because a planted machine takes password logins. The tunnel below carries the forwards on `127.0.0.1`, which the check cases of the range test use. The forwards on the addresses of the planted machines are for the fix cases, which run on the range host itself. The tool's machine reaches the forwards on the range host itself, or through an SSH tunnel. The tunnel uses the same port numbers and goes to `<range user>@<range host>` from the local settings:

```sh
ssh -N -L 2201:127.0.0.1:2201 -L 2202:127.0.0.1:2202 -L 2203:127.0.0.1:2203 -L 2204:127.0.0.1:2204 -L 2205:127.0.0.1:2205 -L 2206:127.0.0.1:2206 "$SEAWALL_RANGE_USER@$SEAWALL_RANGE_HOST"
```

The command has the ports of Debian 13 and Ubuntu 24.04. For the machines of Debian 12 and Ubuntu 22.04, add the ports 2207 to 2212 in the same way.

A test of the tool's own connection uses the keys and the host keys of the run, and nothing of the SSH setup of the account that runs the range:

```sh
ssh -F /dev/null -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o UserKnownHostsFile=<dir>/run/known_hosts -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -i <dir>/run/read_key -p 2201 seawall-read@127.0.0.1 inspect helper_checksum
```

## The admin channel

The QEMU guest agent gives each machine a second way in, which SSH and sudo do not control. `up.sh` gives each machine a `virtio-serial` port named `org.qemu.guest_agent.0`, on the Unix socket `<dir>/run/<name>.qga` of the range host. `provision.sh` installs `qemu-guest-agent` from the machine's apt snapshot and starts it. The agent runs as root and answers JSON commands on the port, such as `guest-exec` and `guest-file-read`.

The cases `signed-plans`, `hardware-keys-only`, `default-expected` and `fix-closes` of `seawall-range-test` read machine state through this channel, so a fix to SSH or sudo cannot cut them off. The case `helper-checksum` changes the helper of a clean machine through it and puts the first file back. `hardware-keys-only` also changes the approvers file through it and puts the first file back. The case `state-kinds` reads the owners and modes of the helper's folders through it. The case `firewall-persist` reboots its machines and runs `systemctl` through it, and `firewall-reads` replaces a firewall table through it. After a failure, both also read the state of the machine's network, SSH server and firewall through the channel. The cases `firewall-reload-idle`, `firewall-reload-busy` and `firewall-load-tables` start their script through it. The case `by-hand` runs the commands of `seawall fix manual` through it, and reads and reboots its machines as `firewall-persist` does. The case `decline` runs those commands through it too. The cases `way-in`, `way-in-cut` and `way-in-old` run commands as each account, hold the lock of the helper and change the way in through it. The case `check-service` plants closed files and changes units through it. The case `validation` asks about a port, reads the SSH log, reboots its planted machines and puts them back through it. After any failed case, the test also reads the state of the apt jobs of the `default` machines through it. The other cases read state over SSH, as the tool does. The channel adds no account, sudo rule or SSH setting to the machine. Only the range host reaches the socket, as with the forwards on `127.0.0.1`.

## The range test

`seawall-range-test`, the crate [crates/range-test](../crates/range-test/README.md), is the range test. One run checks a running range from end to end:

*   It runs the checks of the tool on the planted and clean machines. Each check that the range plants must be `finding` on a planted machine. Each check must be `clean` on a clean one. The exceptions are `boot-fips-mode`, `audit-boot-enabled` and `audit-backlog-limit`, which are `finding` on every machine.
*   It compares every check on each `default` machine with the expected file of its distribution.
*   It runs each fix of the tool on the planted machines, and its reverse.
*   It sends refused inputs and signed plans to the helper of each machine.

This run needs Linux, `cargo`, `gcc`, `python3`, `tar` and `xz`, and no root. It runs on the range host or on the CI runner, because the fix cases reach the planted machines on their own addresses. Run it as the user that ran `up.sh`, whom the run's `approvers` file names, from the repository root:

```sh
range/up.sh
cargo run --locked --release -p range-test -- --run <dir>/run
range/down.sh
```

The run folder must hold `scope.toml`, `read_key`, `write_key`, `approver_ed25519` and `approvers`. The test never writes to it. It reads the role, the distribution and the address of each machine from `machines.toml`. With `SEAWALL_RANGE_MACHINES`, it reads the file that the variable names, the one that `up.sh` read. A planted machine without an address stops the run with `FAIL setup`.

The test runs from a scratch folder and never changes the shipped code. It builds the gateway, the executor, the command line and the package shelf of the tree. It also builds one gateway from a changed scratch copy of the tree, for two failure cases. Each gateway gives both roles to the primary group of the user that runs the test.

The cases, in order:

| Case | What passes |
| --- | --- |
| `build` | Each build works, and the two gateways are different binaries |
| `full-check` | `seawall check` on the planted and clean machines exits 1. Each check is `finding` on each planted machine, except the checks that the range cannot plant and those that only a variant plants, which are `clean` there. Each check is `clean` on each clean machine. Three checks are `finding` on every machine: `boot-fips-mode`, `audit-boot-enabled` and `audit-backlog-limit`. The states must also be those of `plants.toml` in the profile `strict`. The plants of variants are not part of it. The text form prints the `corr` first and exits with the exit code of the run |
| `clean-target` | `seawall check --target debian-clean --profile baseline` exits 0, and each check is `clean` |
| `host-key` | With the host key of `debian-clean` pinned for `debian-planted`, the check of `debian-planted` is `refused` with `host_key_mismatch` |
| `helper-checksum` | With one more byte in the helper of `debian-clean`, the gateway of the tree refuses the machine with `helper_checksum_mismatch`. The case then puts the first helper back |
| `helper-fails` | A gateway whose `packages.toml` names `seawall-range-broken` gets `check_failed` with `read_failed` for `package-below-fixed` on `debian-planted` |
| `default-expected` | Every check on each `default` machine has the state of `checks-library/expected/<distribution>.toml`. A failure names the differences of every machine. The check run makes exactly one connection to `seawall-check.socket`, and the journal has the two lines of that call |
| `fix-closes` | The fix of `ssh-password-login`, `default-account-unlocked` and `management-port-public` on each planted machine, approved with the range's approver key, ends `applied`, and the check is then `clean`. Without the finding, there is no plan and the case fails. One of these checks, a `strict` check of `debian-planted`, takes at most 120 seconds and makes exactly one connection to `seawall-check.socket` |
| `reverse` | The reverse of each of those plans ends `reversed`, and the fact equals its value before the plan |
| `decline` | On each planted machine, a plan of each of those checks is declined. Its approval with a valid signature is refused, also after a restart of the gateway. The commands that `seawall fix manual` prints make the change by hand. The next check is `clean` and says that Seawall did not make the change. The printed undo brings each fact back. The printed commands run on all planted machines at the same time |
| `health-fails` | With a gateway whose `ssh_reconnect` limit is 1 millisecond, each fix ends `reversed`, and the fact equals its value before the plan |
| `guard-reverse` | The step of each of those fixes is signed and has a guard delay of 30 seconds, and no `confirm` follows. Each changes its fact, and each planted machine reverses them by itself within 120 seconds. Then root applies the firewall fix in the same way, and each machine reverses that too |
| `firewall-persist` | On each planted machine, a reboot before `confirm` removes the firewall rule. A confirmed rule is in force after a reboot, and the boot unit loads it before the network services start. The rule stays after a start, a reload, a restart and a stop of `nftables.service`. After a reboot with `nftables.service` and a unit that conflicts with it enabled, that unit is active and the rule is in force. After its reverse and a reboot, nothing of it is left. The case sets the plants of `nftables.service` and `seawall-range.nft` aside and puts them back. It runs on all planted machines at the same time |
| `firewall-reads` | On all planted machines at the same time, the helper reads the port as restricted in each of 2000 reads while the table of a confirmed rule is replaced |
| `firewall-reload-idle` | On each planted machine, a script opens connections to the restricted port without a pause. Meanwhile, `nftables.service` reloads 300 times and restarts 40 times. No connection gets through, and `listening 8080` never gives `allowed`. Without the drop-in `00-seawall.conf`, connections must get through, or the script cannot see a gap |
| `firewall-reload-busy` | The same as `firewall-reload-idle`, under load |
| `firewall-load-tables` | The same script, with the same control, runs `load-tables` 2,000 times. The rule is also in force after a file error, a missing helper and a held lock. It stays in force with drop-ins and a ruleset path of the operator. With wrong rights on the table file or its folder, the port is open and `seawall-firewall.service` is `failed`. The journal names the table and the port. After the repair and a restart of the unit, the port is restricted without a reboot. When something deletes the table right after a load, it is loaded again |
| `state-kinds` | On each planted machine, a plan that is signed for one kind of fix is refused for the step of another kind. One applied plan of each kind keeps its state, its nonce and its name in the folders of its kind, with the right owner and modes. `seawall-read`, `seawall-write` and `nobody` cannot open the lock file. `pending` lists each plan until its reverse |
| `by-hand` | On each planted machine, the commands that `seawall fix manual` prints leave the same files, rules and facts as the fixes of Seawall, also after a reboot. The hand-made firewall table stays after a start, a reload, a restart and a stop of `nftables.service`. Each undo gives the state from before. The timers of the printed commands undo a change that nobody confirmed |
| `way-in` | On each machine, step 7 of `helper/install.md` passes. Each account reaches only its own sockets, `nobody` reaches none, and no account can change its key file or login folder. A service that is killed gives exit 4. After 300 connections in 2 seconds, the socket still answers. The case runs on all machines at the same time, except for these connections |
| `way-in-cut` | On each planted machine, the SSH connection breaks while an `apply` with a guard delay of 30 seconds waits. The change is made all the same, and the machine then reverses it by itself. The case runs on all planted machines at the same time |
| `way-in-old` | On one planted machine, the key lines, the `sudo` rule and the home folders of an earlier version are beside the new helper. Every call over SSH is refused with the reason. The case then puts the new way in back |
| `check-service` | On each machine, every fact through the socket has the value that the helper gives as root, also with closed files. The three readers refuse everything outside their lists. A service with one right too many or too few stops. This includes the SSH fix and the firewall fix. The programs that the SSH fix and the firewall fix start can make no call that signals, slows or looks into another process. The same holds for the undo of each. An attack program in the place of the helper, in the services of the reads and in those of the SSH fix and the firewall fix, can do exactly what [docs/threat-model.md](../docs/threat-model.md) says. The case runs on all machines at the same time |
| `refused-forced` | Every refused case of the helper's tests, sent through the forced commands of both accounts to each planted machine, is refused. Each other machine gets one case for each account. With `SEAWALL_CHECK_ALL=true`, every machine gets every case. `pending` is unchanged, and `none` on each clean machine |
| `signed-plans` | On `debian-planted`, a plan signed with the range's approver key applies and reverses, and each bad plan is refused with its reason. A plan that `apply cancel` used up is refused too |
| `hardware-keys-only` | On the same machine, with the line `hardware-keys-only` in its approvers file, a plan signed by the range's key file is refused. A plan signed by an emulated hardware key applies and reverses |
| `copy-shelf` | `seawall-copy-fetch` puts the packages of each `default` machine on a shelf, from the real archives of Debian and Ubuntu. Each one is there with its SHA-256, or the report names its gap. The name of a made-up in-house package is in no request. Only `--case copy-shelf` runs it. The jobs `shelf` of [copies.yml](../.github/workflows/copies.yml) do that every day and before a release. It has 60 minutes for all machines together, and it needs the internet |
| `feed-service` | On each clean machine, the packaged daily download of the security data runs with every limit of its unit, and the gateway reads what it writes. The case also runs the offline commands of [docs/install.md](../docs/install.md). It runs the download once with the real feeds and prints the result, which cannot fail the case. Then it removes everything that it installed |
| `verify-chain` | The export of each record of the run passes `scripts/verify_chain.py` |
| `validation`, only with `--case validation` | On each planted machine, two questions from the network show that the fixes of `ssh-password-login` and `management-port-public` work. The case asks which login methods the SSH server offers, and whether port 8080 opens. The answers change with the fixes, stay after a reboot and change back with the undo. When only the SSH files change, the server still offers a password. A clean machine offers no password, and its port is closed |

The fixture of `helper-fails` is on `debian-planted`: `provision.sh` adds a `dpkg` status entry for the package `seawall-range-broken` in the state `half-installed`, after the plant script. `inspect package_version` exits 1 for that state, as [helper/install.md](../helper/install.md) says. No shipped check names the package, so the full check of `debian-planted` still gives a finding of every planted check. A clean machine has no such entry, so it stays clean for every check that reads packages.

The fix cases change the planted machines and reverse each change. A run that fails in `fix-closes` can leave a fix applied, so end every run with `down.sh`. When the timed check takes more than 120 seconds, `fix-closes` stops with the fix of `ssh-password-login` applied on `debian-planted`, and `reverse` does not run. If you kept the range, start a new one before the next run. `signed-plans` runs after the fix cases, which leave `guest` unlocked, as it needs.

Each case writes a scope file of its own in the scratch folder, with only the targets it uses. The check cases put `SEAWALL_RANGE_TARGET_HOST` (default `127.0.0.1`) as the host of each target. A gateway in a container reaches the tunnel of "Reach the machines" on its host as `host.docker.internal`. In that case, set `SEAWALL_RANGE_TARGET_HOST=host.docker.internal`. The fix cases put each planted machine's own address as its host, so that the health check `tcp_connect` reaches its port 8080.

The options:

*   `--case <name>` runs one case, and first the cases it needs: `build` for `copy-shelf`, `setup` and `feed-service` and for a case that uses a gateway, and `fix-closes` for `reverse`. After `fix-closes`, it also runs `reverse`, so that a run that passes leaves no fix applied. Only this option runs `validation`.
*   `--cases <name>[,<name>...]` runs these cases, in the order of the table. For each other case, it prints `range-test: left out: <case>`. The list must hold every case that one of its cases needs, and `reverse` with `fix-closes`.
*   `--build <folder>` builds the programs of the case `build` into a folder that must not exist yet. With `--cases <name>[,<name>...]`, it builds only those that these cases use. It takes no other option and runs no case. A run with `--built <folder>` takes the programs from there. Its case `build` then checks that each program that the cases use is there and that the two gateways differ.
*   `--distribution <d>[,<d>...]` runs every case on the machines of the listed distributions. It goes with `up.sh --distribution`.
*   `--export <folder>` copies the checked export of the fix cases' record to a folder that must not exist yet. The parent of the folder must exist.
*   `--out <folder>` writes the helper calls of `signed-plans` to `<folder>/signed-plans.jsonl`.
*   `--bless-expected` writes the expected files of the default machines from the range, for review in a pull request.

Each case prints `ok <case>`, or `skip <case>: <reason>` when it needs a machine of another distribution. The first failure prints `FAIL <case>: <what differed>` and stops the run. After it comes one line for each `default` machine with the state of its apt jobs. A run on a range of `up.sh --planted` prints no such line. The last line is `range-test: PASS` (exit 0) or `range-test: FAIL <case>` (exit 1). A usage error exits 2. [crates/range-test/README.md](../crates/range-test/README.md) gives each case in full.

On a pull request and in the merge queue, the `integration` workflow runs the test in up to eight parallel legs. On a pull request, only the cases run that the change can affect. The table `range_legs` in `scripts/check-integration.sh` divides the cases over four legs. Each one runs with Debian 13 and Ubuntu 24.04 as `newest-<name>`, and with Debian 12 and Ubuntu 22.04 as `older-<name>`. The daily run and the run before a release have the legs `newest` and `older` instead, which run every case. The leg `domain` runs the containers of [range/domain/](domain/README.md), and the leg `aarch64` runs the aarch64 tests of the helper.

Each leg calls `scripts/check-integration.sh` on a GitHub-hosted runner, as [AGENTS.md](../AGENTS.md) "The integration check" says. A leg whose cases include `verify-chain` passes `--export <dir>/fixes-record` and `--out <dir>/signed-plans-record`. Then the step `conform` converts the export with `seawall-record-trace`, and `everystate conform` checks each plan's lines against `specs/Record.tla` and `specs/FixFlow.tla` ([specs/README.md](../specs/README.md), "Trace conformance"). The same step checks the helper calls of `signed-plans` against `specs/SignedPlans.tla` ([specs/README.md](../specs/README.md), "The signed-plans trace"). The proof that a record with a line out of order fails is `scripts/tests/test_record_conform.sh` in `scripts/check.sh`. For the helper calls, it is `scripts/tests/test_signed_plans_conform.sh`. The stub test of `check-integration.sh` covers only how the step is wired. Only a leg with `verify-chain` uploads the two records. The legs `newest-gateway` and `newest` upload the export as the artifact `fixes-record` and the helper calls as the artifact `signed-plans-record`. The legs `older-gateway` and `older` add `-older` to both names. The record of one such run is in [docs/runs/fixes/](../docs/runs/fixes/README.md), and the reason that each refused plan returned in a CI run is in [docs/runs/signed-plans/](../docs/runs/signed-plans/README.md). The record of a run on the owner's range host is not published, because its lines name the user that ran the test.

## The witness

The witness shows whether a packet gets out of the thing under test. It is for the copy machine, which runs a copy of a server on a closed network and is not built yet. A systemd unit with no work runs in its place.

The witness is the network namespace `seawall-witness` on a Linux host. One veth pair joins it to the host, and it has no other link and no default route. It plays three machines, with addresses that are reserved for documentation:

| Machine | IPv4 | IPv6 |
| --- | --- | --- |
| The server | `192.0.2.10` | `2001:db8:77::10` |
| Its database | `192.0.2.11` | `2001:db8:77::11` |
| Its mail server | `192.0.2.12` | `2001:db8:77::12` |

The host has `192.0.2.1` and `2001:db8:77::1`. No program listens in the namespace. Its kernel answers a ping and refuses a TCP connection at once.

`tcpdump` records each packet that comes into the namespace. At the end of each recording, the suite sends one UDP packet to each of the six addresses. The packets of each recording hold new bytes. A recording passes only when all of these are true:

*   Each of the six packets arrived exactly once, so the witness listened to the end.
*   No other packet came for the witness or for an address outside this network.
*   `tcpdump` reports 0 dropped packets.

Four kinds of packets always pass, because the kernel of the host sends them without a request:

*   ARP
*   Packets to the multicast addresses `224.0.0.0/24` and `ff02::/16`
*   Packets to link-local IPv6 addresses
*   Neighbour discovery to an address of the witness: ICMPv6 types 135 and 136

The suite prints how many of them each recording had. A pass does not prove that the thing under test sent none of them.

The witness sees only packets that the host sends to its two networks, `192.0.2.0/24` and `2001:db8:77::/64`. A packet to any other address takes another route of the host, and no recording shows it. A pass says nothing about those packets.

The suite needs `ip`, `tcpdump` and `systemd-run`. It needs root, because it makes a namespace and starts a unit. Build it as your own user, and run only the program as root:

```sh
cargo build --locked -p range-test
sudo target/debug/seawall-range-test --suite copies --kvm <yes|no>
```

With `--kvm yes`, the unit gets `/dev/kvm`. The host needs the device in both forms, because the case `empty-unit` checks that the unit without it cannot open it. The unit is in the group `kvm` in both forms. So the device can have the mode 0660 and that group, as on Debian and Ubuntu.

[crates/range-test/README.md](../crates/range-test/README.md), "The copies suite", lists the cases.

A run that gets KILL leaves the namespace, its link `sw-runner` and sometimes `tcpdump`. The next run then refuses to start. When no other run uses the namespace, remove the link first. This also ends `tcpdump`, which otherwise keeps the link on the host:

```sh
sudo ip link del sw-runner
sudo ip netns del seawall-witness
```

The workflow [copies.yml](../.github/workflows/copies.yml) runs the suite in two jobs, with and without `/dev/kvm` for the unit. Each of these jobs also starts the range machine `debian-default` with `up.sh --machine`, as the target. No case uses the target yet.

## How a machine is provisioned

Each machine boots the official cloud image of its distribution with cloud-init and the NoCloud data source. `up.sh` writes a `user-data` and a `meta-data` file for each machine. It puts them on the seed, a vfat disk of 64 MiB labelled `CIDATA`. The helper binary goes on the seed as the file `seawall-helper`, and the machine's plant script as `plants.sh`, not in the user data. The package lists go on it last, as the folder `lists`. It uses `mkfs.vfat` and `mcopy`, which need no root.

*   The machine gets one ed25519 host key from the run and no other.
*   On a `clean` or `planted` machine, `users: []` turns off the image's default account, `debian` or `ubuntu`. That account is on the account list of `default-account-unlocked`, and a clean machine must have no account of that list. `ssh_pwauth` is `true` on a planted machine and `false` on a clean one.
*   On a `clean` or `planted` machine, `bootcmd` stops and masks the automatic apt jobs, so that the package versions stay as planted.
*   `write_files` puts `provision.sh`, its settings and staging copies of the installed files under `/var/lib/seawall-range/`. These are the approvers file, the sockets and services of the way in, `seawall-firewall.service`, `nftables-seawall.conf` and `nftables-seawall-ruleset.conf`. `runcmd` runs the script.
*   On a `clean` or `planted` machine, the script replaces the apt sources with the dated snapshot of `machines.toml`. On Ubuntu, those sources also have the updates suite of the release, `noble-updates` or `jammy-updates`. On a `default` machine, it leaves `/etc/apt` as it is, and keeps its package lists and cache under `/var/lib/seawall-range/apt/`. The image's running apt jobs share only the `dpkg` lock with the script, and the script waits up to 300 seconds for it.
*   The apt calls of the script use a source list of their own in `/var/lib/seawall-range/apt/`. `apt-get update` reads the lists on the seed first and the snapshot archive second. The packages then come from the distribution's normal archive first and from the snapshot archive second. The signed lists of the snapshot give the version and the SHA-256 of each package. So `apt` installs only packages of the snapshot. When a call fails, for example on a damaged list, the script runs it once more with the snapshot archive alone. It first updates the lists from that archive, with up to three attempts. A machine of `up.sh --drift` has no snapshot, so its source list names only the normal archives.
*   `apt` tries a download again, at most 8 times, when the server is down or answers with an error such as 503. The pauses between the tries grow from 1 to 30 seconds and take about 2 minutes together. The apt calls of `plants.sh` do the same. Any other error, such as a package that the archive does not have, gets no new try.
*   The script gets all packages of the plants in one download, before it runs `plants.sh`. When that download fails or lasts longer than 300 seconds, `plants.sh` downloads the packages.
*   On Ubuntu, the source list names one mirror list for all suites. With a second mirror list, `apt` 2.4 of Ubuntu 22.04 sometimes mixes up the downloads and repeats them without an end.
*   The script then follows `helper/install.md`: the packages `openssh-server`, `iproute2`, `nftables`, `sudo` and `dbus`, the accounts, the login folders, the sockets of the way in and the two public keys. It also installs `qemu-guest-agent` with the packages and starts it, for the admin channel. A `clean` or `planted` machine also gets `python3`, for the planted listeners.
*   It mounts the seed read-only from `/dev/disk/by-label/CIDATA` at `/run/seawall-range-seed` before the first apt call. The folder is not below `/var`, because a plant mounts another `/var`. After the accounts, it runs `plants.sh`, the output of `seawall-library plants` for the machine. The script runs the planted or the clean actions of "What is planted where", or none on a `default` machine. It installs its packages in one call, except `ypserv`, `inetutils-telnetd` and `autofs`, which have a call of their own on a planted machine. At its end, it checks that each plant took effect. If one did not, it prints `plants.sh: the plant <check id> did not take effect: <what is missing>`, and the start fails. It also fails when a unit failed that no plant wants. For a `oneshot` service that a timer starts and no plant names, it only prints a line. On `debian-planted` it then adds the fixture of the case `helper-fails`, which "The range test" describes. If systemd-timesyncd runs, the script then waits until a time server has set the clock, and fails after 120 seconds without an answer. It then installs the approvers file `/etc/seawall-target/approvers` with the range's test approver key, owner root and mode 0644. It installs the firewall boot unit with the drop-ins of `nftables.service`, and enables the unit. Then it writes a line to `/dev/log` and fails when the socket is missing or the line does not reach the journal. As its last step, it installs the helper binary from the seed. So a `helper_checksum` answer means that every step before it is done. It stops at the first error.

To install a package by hand on a `clean` or `planted` machine, run `apt-get update` first. The lists that the script used do not fit the sources in `/etc/apt`.

Two keys of a machine in `machines.toml` are optional. Each clean and planted machine sets `second_disk`, and no machine sets `boot_kernel` today:

*   `second_disk = true` gives the machine an empty raw disk of 4 GiB, `<dir>/run/<name>.disk2.img`, after the seed. The plants of the mounts find it by its serial, `seawall-disk2`.
*   `boot_kernel = "<release>"` makes the machine run that kernel. After the packages, `provision.sh` installs `linux-image-<release>` from the snapshot. It makes that kernel GRUB's default entry in `/etc/default/grub.d/99-seawall-range.cfg`, with the ids that `/boot/grub/grub.cfg` gives its submenu and entry. It enables the unit `seawall-range-provision.service`, which runs the script again after `network-online.target`, and reboots. cloud-init does not run `runcmd` a second time. On the second boot, the script fails unless `uname -r` is the release. It then disables the unit and goes on with the accounts. `up.sh` waits for `helper_checksum` as for any machine.

Each machine is one `qemu-kvm` process of the account that runs the range, with user-mode networking, so the range needs no bridge, no tap device and no root.

The disks of a machine have `cache=unsafe`: QEMU does not wait for the disk of the host when the machine syncs. A disk is damaged when QEMU gets KILL or the host loses power. No start uses such a disk again, because each start makes new disks, and `--prepare` stores a disk only after its machine powered off and QEMU ended. A reboot inside a machine loses nothing, because QEMU goes on.

## What is planted where

Each planted machine has one weakness for each check of `checks-library/`, except 30 checks. Only a variant plants 17 of them. Without that variant, they are `clean` there. The range cannot plant the other 13. The last three of this list are a finding on every machine, a clean one too, and the first ten are `clean` on a planted one:

*   `ssh-pubkey-auth` and `service-ssh-active`: the tool signs in with a key through `ssh.service`, so a machine without either refuses every read.
*   `accounts-root-locked-or-set`: an empty root password opens the machine to the whole range network.
*   `accounts-root-gid0`: the files that `root` makes get the wrong group, which breaks services of the image.
*   `sudo-installed`: the other checks of sudo read its settings with `cvtsudoers` of this package, so they cannot run without it.
*   `pam-unix-present`: a login stack without `pam_unix.so` refuses every password.
*   `logging-journald-active`: a stopped journal hides the logs of the range.
*   `boot-apparmor-at-boot` and `boot-apparmor-installed`: they need a boot with other kernel parameters.
*   `mount-dev-shm-separate`: systemd mounts `/dev/shm` at each boot, and the services of the machine need it.
*   `boot-fips-mode`: the kernels of the images have no FIPS mode that a machine can turn on.
*   `audit-boot-enabled` and `audit-backlog-limit`: they need a boot with other kernel parameters.

A clean machine has none of the other weaknesses. `plants.toml` holds these actions, and `seawall-library plants` writes them into the plant script of each machine.

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `ssh-password-login` | `PasswordAuthentication yes` in `/etc/ssh/sshd_config.d/10-seawall-range.conf`, which sorts after the helper's `00-seawall.conf` | `ssh_password_login`: `enabled` | `disabled` (the same file with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`) |
| `default-account-unlocked` | Account `guest` with an empty password (`passwd -d`), which `passwd -S` shows as `NP` | `account_state guest`: `unlocked` | `absent` |
| `management-port-public` | A listener on port 8080 of every address: `python3 -m http.server` on an empty folder, as a systemd service with `DynamicUser=yes`, with no firewall rules | `listening 8080`: `non-local firewall=allowed` | `not-listening` |
| `package-below-fixed` | `libde265-0` at the version of the release suite, held with `apt-mark hold` | `package_version libde265-0`: `1.0.15-1+deb13u2` (Debian 13), `1.0.11-1+deb12u2` (Debian 12), `1.0.15-1build3` (Ubuntu 24.04), `1.0.8-1` (Ubuntu 22.04) | `1.1.3-0+deb13u1` (Debian 13), `1.0.11-1+deb12u4` (Debian 12), `1.0.15-1ubuntu0.2` (Ubuntu 24.04), `1.0.8-1ubuntu0.3` (Ubuntu 22.04), from the security suite, not held |
| `firewall-default-drop` | `nftables.service` with the stock file, whose chains filter nothing | `firewall_input`: `none accept no no` | `nftables drop yes no`: the table `seawall-default`, which the unit `seawall-range-firewall.service` loads at each boot |
| `firewall-loopback-only-local` | The same service | `firewall_input`: `none accept no no` | `nftables drop yes no`, from the same table |
| `firewall-open-ports-ruled` | A listener on port 8081 of every address, as the unit `seawall-range-8081.service` | A line of `listening_ports`: `tcp 8081 non-local seawall-range-8081.service no` | No such line. The table names each port that listens on a non-local address, so each has `yes` |
| `firewall-unexpected-listener` | A listener on port 9999 of every address, as the unit `seawall-range-9999.service` | A line of `listening_ports`: `tcp 9999 non-local seawall-range-9999.service no` | No such line. Each service that listens is on the list of expected services |
| `firewall-seawall-tables-loaded` | The file `/etc/seawall-target/nftables/seawall-range.nft`, which is not loaded. It has no mark, so no restart and no reboot loads it | `seawall_tables`: `seawall-range missing` | `seawall-default loaded` |

The other checks of accounts read the account and login files. Their plants come after the plants that install a package or start a service. The plants of a variant run before the first odd entry of `/etc/passwd`, `/etc/shadow` or `/etc/group`. A clean machine gets no account from them:

| Check | Planted machine | Value that the check finds | Clean machine |
| --- | --- | --- | --- |
| `accounts-empty-password` | Account `guest2` with an empty password | `accounts`: state `empty` | No such account |
| `accounts-password-shadowed` | A line `guest3` in `/etc/passwd` with a text in the password field | `accounts`: state `in-passwd` | No such line |
| `accounts-root-locked` | A text in the password field of `root` in `/etc/shadow` | `accounts`: `root` with the state `set` | `locked` |
| `accounts-duplicate-name` | Two lines `dupname` in `/etc/passwd` | `accounts`: `dupname` twice | No such line |
| `accounts-duplicate-uid` | A line `guest4` with the user id of `guest` | `accounts`: `2000` twice | No such line |
| `accounts-encrypt-method` | `ENCRYPT_METHOD MD5` in `/etc/login.defs` | `config_value`: `MD5` | The image: `YESCRYPT` (Debian 13), `SHA512` (the others) |
| `accounts-home-owner-mode` | The home folder of `guest2` with mode 0777 | `accounts`: home mode `0777` | No such account |
| `accounts-invalid-shell-locked` | Account `svcplant` with the shell `nologin` and a text in its password field | `accounts`: state `set` | No such account |
| `accounts-root-path` | A line `PATH=` in `/etc/environment` with `/tmp` at the end | `root_path`: `/tmp` with mode `1777` | No such folder |
| `accounts-shadow-group-empty` | `svcplant` in the group `shadow` | `groups`: `shadow` with the member `svcplant` | No member |
| `accounts-system-no-shell` | The shell `/bin/bash` for `daemon` | `accounts`: `daemon` with `/bin/bash` | `/usr/sbin/nologin` |
| `accounts-uid0-only-root` | A line `toor` with user id 0 | `accounts`: `toor` with `0` | No such line |
| `groups-gid0-only-root` | A group `wheel0` with group id 0 | `groups`: `wheel0` with `0` | No such group |
| `accounts-existing-max-age` | A maximum age of 99999 for `svcplant` | `accounts`: maximum `99999` | No account has a password |
| `accounts-existing-min-age` | A minimum age of 0 for `svcplant` | `accounts`: minimum `0` | No account has a password |
| `accounts-existing-inactive` | No inactive days for `svcplant` | `accounts`: inactive `-1` | No account has a password |
| `accounts-gid-exists` | A line `guest5` with the group id 4242, which no group has | `accounts`: known group `no` | No such line |
| `accounts-home-exists` | A line `guest6` with a home folder that does not exist | `accounts`: home mode `absent` | No such line |
| `accounts-inactive` | `INACTIVE=-1` in `/etc/default/useradd` | `config_value`: `-1` | `INACTIVE=45` |
| `accounts-last-change-past` | A last password change of `guest2` in the year 2049 | `accounts`: change in the future `yes` | No such account |
| `accounts-nologin-not-in-shells` | A line `/usr/sbin/nologin` in `/etc/shells` | `shells`: that line | No such line |
| `accounts-pass-max-days` | `PASS_MAX_DAYS 99999` in `/etc/login.defs` | `config_value`: `99999` | `PASS_MAX_DAYS 365` |
| `accounts-pass-min-days` | `PASS_MIN_DAYS 0` in `/etc/login.defs` | `config_value`: `0` | `PASS_MIN_DAYS 1` |
| `accounts-pass-warn-age` | `PASS_WARN_AGE 0` in `/etc/login.defs` | `config_value`: `0` | `PASS_WARN_AGE 7` |
| `accounts-root-umask` | `umask 022` in the `.bashrc` of `root` | `shell_settings`: `umask_root 022 -` | `umask 027` |
| `accounts-shell-timeout` | `TMOUT=0` in `/etc/profile.d/seawall-range-tmout.sh` | `shell_settings`: `tmout 0 not-readonly` | `TMOUT=900`, readonly |
| `accounts-umask-login-defs` | `UMASK 022` in `/etc/login.defs` | `config_value`: `022` | `UMASK 027` |
| `groups-duplicate-gid` | A group `dupgrp` with the group id 100 of `users` | `groups`: `100` twice | No such group |
| `groups-duplicate-name` | Two lines `dupgroup` in `/etc/group` | `groups`: `dupgroup` twice | No such line |

`guest` and `guest2` have an empty password. No password opens any other account of this table. A planted password field holds `seawall-range-no-password`, which is not a hash. An account with no line in `/etc/shadow` accepts no password. `svcplant`, the member of `shadow`, has no login shell, so no account with an empty password can read `/etc/shadow`.

The other checks of the SSH server's settings read `sshd_option` or `sshd_match_keywords`. Each keyword has its own file, `/etc/ssh/sshd_config.d/11-seawall-range-<keyword>.conf`, and the `Match` block has `11-seawall-range-match.conf`. Each of these files has mode 0644 on a planted machine and 0600 on a clean one. The files hold these lines:

| Check | Line on a planted machine | Fact and value on a planted machine | Line and value on a clean machine |
| --- | --- | --- | --- |
| `ssh-access-limited` | A comment only, so no list is set | `sshd_option` of `allowusers`, `allowgroups`, `denyusers` and `denygroups`: `unset` | `AllowGroups seawall-read seawall-write`, so `allowgroups` has the two groups |
| `ssh-ciphers-fips` | `Ciphers +aes256-cbc` | `sshd_option ciphers`: the default list and `aes256-cbc` | The FIPS list: that list |
| `ssh-ciphers-no-weak` | `Ciphers +aes256-cbc` | `sshd_option ciphers`: the default list and `aes256-cbc` | The FIPS list: that list |
| `ssh-empty-passwords-off` | `PermitEmptyPasswords yes` | `sshd_option permitemptypasswords`: `yes` | `PermitEmptyPasswords no`: `no` |
| `ssh-gssapi-off` | `GSSAPIAuthentication yes` | `sshd_option gssapiauthentication`: `yes` | `GSSAPIAuthentication no`: `no` |
| `ssh-hostbased-off` | `HostbasedAuthentication yes` | `sshd_option hostbasedauthentication`: `yes` | `HostbasedAuthentication no`: `no` |
| `ssh-ignore-rhosts` | `IgnoreRhosts no` | `sshd_option ignorerhosts`: `no` | `IgnoreRhosts yes`: `yes` |
| `ssh-kex-fips` | `KexAlgorithms +diffie-hellman-group14-sha1` | `sshd_option kexalgorithms`: the default list and `diffie-hellman-group14-sha1` | The FIPS list: that list |
| `ssh-kex-no-weak` | `KexAlgorithms +diffie-hellman-group14-sha1` | `sshd_option kexalgorithms`: the default list and `diffie-hellman-group14-sha1` | The FIPS list: that list |
| `ssh-login-grace-time` | `LoginGraceTime 120` | `sshd_option logingracetime`: `120` | `LoginGraceTime 60`: `60` |
| `ssh-macs-fips` | `MACs +hmac-sha1` | `sshd_option macs`: the default list, which holds `hmac-sha1` | The FIPS list: that list |
| `ssh-macs-no-weak` | `MACs +hmac-sha1` | `sshd_option macs`: the default list, which holds `hmac-sha1` | The FIPS list: that list |
| `ssh-match-overrides` | `Match User nobody` with `PermitRootLogin yes` | `sshd_match_keywords`: `permitrootlogin` | No `Match` block: `none` |
| `ssh-max-auth-tries` | `MaxAuthTries 10` | `sshd_option maxauthtries`: `10` | `MaxAuthTries 4`: `4` |
| `ssh-max-startups` | `MaxStartups 10:30:100` | `sshd_option maxstartups`: `10:30:100` | `MaxStartups 10:30:60`: `10:30:60` |
| `ssh-pubkey-auth` | Not planted: the tool signs in with a key | `sshd_option pubkeyauthentication`: `yes` | The default: `yes` |
| `ssh-root-login-off` | `PermitRootLogin yes` | `sshd_option permitrootlogin`: `yes` | `PermitRootLogin no`: `no` |
| `ssh-tcp-forwarding-off` | `AllowTcpForwarding yes` | `sshd_option allowtcpforwarding`: `yes`, and `disableforwarding`: `no` | `AllowTcpForwarding no`: `no` |
| `ssh-use-pam` | `UsePAM no` | `sshd_option usepam`: `no` | `UsePAM yes`: `yes` |
| `ssh-x11-forwarding-off` | `X11Forwarding yes` | `sshd_option x11forwarding`: `yes`, `disableforwarding`: `no`, `package_version openssh-server`: the version of the image, and `sshd_match_keywords`: `permitrootlogin` | `X11Forwarding no`: `no` |
| `ssh-user-environment-off` | `PermitUserEnvironment yes` | `sshd_option permituserenvironment`: `yes` | `PermitUserEnvironment no`: `no` |
| `ssh-log-level` | `LogLevel QUIET` | `sshd_option loglevel`: `SILENT` | `LogLevel VERBOSE`: `VERBOSE` |
| `ssh-banner` | `Banner none` | `sshd_option banner`: `none` | `Banner /etc/issue.net`: `/etc/issue.net` |
| `ssh-client-alive-count` | `ClientAliveCountMax 3` | `sshd_option clientalivecountmax`: `3` | `ClientAliveCountMax 1`: `1` |
| `ssh-client-alive-interval` | `ClientAliveInterval 0` | `sshd_option clientaliveinterval`: `0` | `ClientAliveInterval 300`: `300` |
| `ssh-max-sessions` | `MaxSessions 20` | `sshd_option maxsessions`: `20` | `MaxSessions 10`: `10` |
| `ssh-x11-localhost` | `X11UseLocalhost no` | `sshd_option x11uselocalhost`: `no` | `X11UseLocalhost yes`: `yes` |

The FIPS lists are those of the `-fips` checks in [checks-library/ssh.toml](../checks-library/ssh.toml). Two checks of one keyword, such as `ssh-ciphers-fips` and `ssh-ciphers-no-weak`, share one file. The default lists of ciphers and key exchanges differ between releases. For those checks, `plants.toml` has one entry for each different list.

The checks of the SSH files and of the SSH client have these plants:

| Check | Planted machine | Fact and value on a planted machine | Clean machine |
| --- | --- | --- | --- |
| `ssh-config-perms` | `/etc/ssh/sshd_config` with mode 0666 | `file_meta sshd_config`: `file 0666 root root` | Mode 0600 |
| `ssh-dropin-perms` | `/etc/ssh/sshd_config.d/11-seawall-range-perms.conf`, a comment only, with mode 0666 | A line of `glob_meta sshd_dropins`: that path with `file 0666 root root` | Every drop-in has mode 0600, also `60-cloudimg-settings.conf` of the Ubuntu images |
| `ssh-host-private-keys` | `/etc/ssh/ssh_host_seawall_range_key`, a comment and no key, with mode 0644 | A line of `glob_meta ssh_host_private_keys`: that path with `file 0644 root root`. `sshd_host_keys` gives `/etc/ssh/ssh_host_ed25519_key file 0600 root root` on both machines, because no `HostKey` line names the planted file | The same file with mode 0600 |
| `ssh-host-public-keys` | `/etc/ssh/ssh_host_ed25519_key.pub` with mode 0666 | `glob_meta ssh_host_public_keys`: that path with `file 0666 root root` | Mode 0644 |
| `ssh-client-ciphers-fips` | `/etc/ssh/ssh_config.d/10-seawall-range-ciphers.conf`, a comment only | `config_value ssh_client Ciphers`: `unset` | The same file with the FIPS list: that list |
| `ssh-client-macs-fips` | `/etc/ssh/ssh_config.d/10-seawall-range-macs.conf`, a comment only | `config_value ssh_client MACs`: `unset` | The same file with the FIPS list: that list |

The real host key keeps mode 0600 on a planted machine. sshd ignores a private key that other accounts can read, and it does not start without a key.

The checks of `files` read `file_meta` or `glob_meta`:

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `files-hosts-equiv` | A file with only a comment: `/etc/hosts.equiv` on Debian, `/etc/ssh/shosts.equiv` on Ubuntu | `file_meta hosts_equiv` (Debian) or `file_meta shosts_equiv` (Ubuntu): `file 0644 root root`. The other one is `absent` | Both are `absent` |
| `files-bin-dirs` | Mode `0757` on `/usr/local/bin` | A line of `glob_meta bin_dirs`: `/usr/local/bin directory 0757 root root` | The line has `0755` |
| `files-group` | Mode `0646` on `/etc/group` | `file_meta group`: `file 0646 root root` | `file 0644 root root` |
| `files-group-backup` | Mode `0646` on `/etc/group-` | `file_meta group_backup`: `file 0646 root root` | `file 0644 root root` |
| `files-gshadow` | Mode `0644` on `/etc/gshadow` | `file_meta gshadow`: `file 0644 root shadow` | `file 0640 root shadow` |
| `files-gshadow-backup` | Mode `0644` on `/etc/gshadow-` | `file_meta gshadow_backup`: `file 0644 root shadow` | `file 0640 root shadow` |
| `files-lib-dirs` | Mode `0757` on `/usr/local/lib` | A line of `glob_meta lib_dirs`: `/usr/local/lib directory 0757 root root` | The line has `0755` |
| `files-opasswd` | Mode `0644` on `/etc/security/opasswd` | `file_meta opasswd`: `file 0644 root root` | `file 0600 root root` |
| `files-passwd` | Mode `0646` on `/etc/passwd` | `file_meta passwd`: `file 0646 root root` | `file 0644 root root` |
| `files-passwd-backup` | Mode `0646` on `/etc/passwd-` | `file_meta passwd_backup`: `file 0646 root root` | `file 0644 root root` |
| `files-shadow` | Mode `0644` on `/etc/shadow` | `file_meta shadow`: `file 0644 root shadow` | `file 0640 root shadow` |
| `files-shadow-backup` | Mode `0644` on `/etc/shadow-` | `file_meta shadow_backup`: `file 0644 root shadow` | `file 0640 root shadow` |
| `files-tls-private-keys` | The file `/etc/ssl/private/seawall-range.key` with mode `0644`. It holds no key | A line of `glob_meta ssl_private`: `/etc/ssl/private/seawall-range.key file 0644 root root` | No such line. The folder is empty |
| `files-auth-log` | Debian: the file `/var/log/auth.log` with mode `0644`. Ubuntu: mode `0644` on the file of the image | `file_meta auth_log`: `file 0644 root adm` (Debian), `file 0644 syslog adm` (Ubuntu) | `absent` (Debian), `file 0640 syslog adm` (Ubuntu) |
| `files-cloud-init-log` | Mode `0644` on `/var/log/cloud-init.log` | `file_meta cloud_init_log`: `file 0644 root adm` (Debian), `file 0644 syslog adm` (Ubuntu) | `file 0640 root adm` (Debian), `file 0640 syslog adm` (Ubuntu). On Debian 12, the plant sets the mode, because the image has `0644` |
| `files-journal-dirs` | Mode `2757` on `/var/log/journal` | A line of `glob_meta journal_dirs`: `/var/log/journal directory 2757 root systemd-journal` | The line has `2755` |
| `files-journal-files` | The file `/var/log/journal/seawall-range/seawall-range.txt` with mode `0644` | A line of `glob_meta journal_files`: `/var/log/journal/seawall-range/seawall-range.txt file 0644 root systemd-journal` | No such line. Each journal file has `0640` |
| `files-journalctl` | Mode `0757` on `/usr/bin/journalctl` | `file_meta journalctl`: `file 0757 root root` | `file 0755 root root` |
| `files-syslog` | Debian: the file `/var/log/syslog` with mode `0644`. Ubuntu: mode `0644` on the file of the image | `file_meta syslog_file`: `file 0644 root adm` (Debian), `file 0644 syslog adm` (Ubuntu) | `absent` (Debian), `file 0640 syslog adm` (Ubuntu) |
| `files-var-log-dir` | Mode `0757` (Debian) or `0777` (Ubuntu) on `/var/log` | `file_meta var_log`: `directory 0757 root root` (Debian), `directory 0777 root syslog` (Ubuntu) | `directory 0755 root root` (Debian), `directory 0775 root syslog` (Ubuntu) |
| `files-wtmp-btmp` | Mode `0666` on `/var/log/wtmp` | A line of `glob_meta login_records`: `/var/log/wtmp file 0666 root utmp` | The line has `0664` |
| `files-issue` | Mode `0646` on `/etc/issue` | `file_meta issue`: `file 0646 root root` | `file 0644 root root` |
| `files-issue-net` | Mode `0646` on `/etc/issue.net` | `file_meta issue_net`: `file 0646 root root` | `file 0644 root root` |
| `files-motd` | Debian: mode `0646` on `/etc/motd`. Ubuntu: the file `/etc/motd` with mode `0646` | `file_meta motd`: `file 0646 root root` | `file 0644 root root` (Debian), `absent` (Ubuntu) |
| `files-shells` | Mode `0646` on `/etc/shells` | `file_meta shells`: `file 0646 root root` | `file 0644 root root` |

The images have no `/etc/hosts.equiv` and no `/etc/ssh/shosts.equiv`. The Debian images have no rsyslog, so they have no `auth.log` and no `syslog`. The Ubuntu images have no `/etc/motd`. A plant writes such a file, and `chmod` changes the mode of a file that the image has. The plants of the account files come after the plants of `accounts`, because `useradd` writes those files again. The path of a journal file holds the machine id, so `files-journal-files` plants a file in a folder of its own.

The checks of `sudo` have these plants. Each file `10-seawall-range-<name>` is in `/etc/sudoers.d`, with mode 0440 and owner root unless the table says otherwise. The rules name the account `guest`.

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `su-restricted` | A comment line at the end of `/etc/pam.d/su`, because the images have no active `pam_wheel.so` rule | `pam_stack su`: no `pam_wheel.so` rule | The rule `auth required pam_wheel.so use_uid group=sugroup`. `groups` has `sugroup` with no member |
| `sudo-all-rules-listed` | `guest ALL=(ALL) ALL` in `10-seawall-range-all` | A line of `sudo_rules`: `/etc/sudoers.d/10-seawall-range-all guest ALL - ALL` | Only the rules of the distribution, for root and the administrator groups |
| `sudo-installed` | Not planted: the other checks of sudo need the package | `package_version sudo`: the installed version | The installed version |
| `sudo-logfile` | A comment only in `10-seawall-range-logfile`, so no log file is set | `sudo_defaults`: no `logfile` line | `logfile /var/log/sudo.log all`, from `Defaults logfile=/var/log/sudo.log` in the same file |
| `sudo-no-authenticate` | `Defaults:guest !authenticate` in `10-seawall-range-authenticate` | A line of `sudo_defaults`: `!authenticate - user` | No such line |
| `sudo-nopasswd-rules` | `guest ALL=(ALL) NOPASSWD: ALL` in `10-seawall-range-nopasswd` | A line of `sudo_rules`: `/etc/sudoers.d/10-seawall-range-nopasswd guest ALL NOPASSWD ALL` | No such line |
| `sudo-timestamp-timeout` | `Defaults timestamp_timeout=-1` in `10-seawall-range-timeout` | A line of `sudo_defaults`: `timestamp_timeout -1 all` | No such line |
| `sudo-use-pty` | `Defaults !use_pty` in `10-seawall-range-pty` | A line of `sudo_defaults`: `!use_pty - all` | `use_pty - all`, from the stock `/etc/sudoers` |
| `sudoers-dropin-perms` | A comment only in `10-seawall-range-perms`, with mode 0644 | A line of `glob_meta sudoers_d`: `/etc/sudoers.d/10-seawall-range-perms file 0644 root root` | Every file has mode 0440 |
| `sudoers-perms` | `/etc/sudoers` with mode 0644 | `file_meta sudoers`: `file 0644 root root` | `file 0440 root root` |

sudo accepts a sudoers file of mode 0644, so the two plants with that mode do not stop the tool.

The checks of the login stack read `pam_stack` and `config_value`. The files of the module settings hold these lines. Each file `11-seawall-range-<key>.conf` is in `/etc/security/pwquality.conf.d/`.

| Check | File | Line and value on a planted machine | Line and value on a clean machine |
| --- | --- | --- | --- |
| `pam-faillock-audit` | `/etc/security/faillock.conf` | No line: `unset` | `audit`: `present` |
| `pam-faillock-deny` | `/etc/security/faillock.conf` | `deny = 10`: `10` | `deny = 5`: `5` |
| `pam-faillock-interval` | `/etc/security/faillock.conf` | `fail_interval = 60`: `60` | `fail_interval = 900`: `900` |
| `pam-faillock-root` | `/etc/security/faillock.conf` | No line: `unset` | `even_deny_root`: `present` |
| `pam-faillock-unlock-time` | `/etc/security/faillock.conf` | `unlock_time = 60`: `60` | `unlock_time = 900`: `900` |
| `pam-pwquality-classes` | `11-seawall-range-minclass.conf` | A comment only: `unset` | `minclass = 4`: `4` |
| `pam-pwquality-dictcheck` | `11-seawall-range-dictcheck.conf` | `dictcheck = 0`: `0` | A comment only: `unset` |
| `pam-pwquality-difok` | `11-seawall-range-difok.conf` | A comment only: `unset` | `difok = 8`: `8` |
| `pam-pwquality-enforcing` | `11-seawall-range-enforcing.conf` | `enforcing = 0`: `0` | A comment only: `unset` |
| `pam-pwquality-maxrepeat` | `11-seawall-range-maxrepeat.conf` | A comment only: `unset` | `maxrepeat = 3`: `3` |
| `pam-pwquality-maxsequence` | `11-seawall-range-maxsequence.conf` | A comment only: `unset` | `maxsequence = 3`: `3` |
| `pam-pwquality-minlen` | `11-seawall-range-minlen.conf` | `minlen = 8`: `8` | `minlen = 14`: `14` |
| `pam-pwquality-root` | `11-seawall-range-enforce_for_root.conf` | A comment only: `unset` | `enforce_for_root`: `present` |

The other checks read the rules of a stack. The plants write whole files under `/etc/pam.d`:

| Check | File | Planted machine | Clean machine |
| --- | --- | --- | --- |
| `pam-nullok-off` | `common-auth` | The `pam_unix.so` line has `nullok` | It does not |
| `pam-unix-strong-hash` | `common-password` | The `pam_unix.so` line has `md5` | It has `yescrypt` |
| `pam-pwhistory-present` | `common-password` | No `pam_pwhistory.so` line | `pam_pwhistory.so remember=24 enforce_for_root use_authtok` |
| `pam-faildelay` | `login` | No `pam_faildelay.so` line | `pam_faildelay.so delay=4000000` |
| `pam-lastlog` | `login` | Debian 13: no `pam_lastlog2.so` line. The others: a `pam_lastlog.so` line without `showfailed` | Debian 13: `pam_lastlog2.so`. The others: `pam_lastlog.so showfailed` |
| `pam-unix-present` | `common-auth` | Not planted: `pam_unix.so` is there | `pam_unix.so` is there |

*   Both machines have the `pam_faillock.so` lines in `common-auth` and the `pam_pwquality.so` line in `common-password`. Without the modules, the checks of their settings are `not_checked`.
*   `libpam-pwquality` comes from the snapshot on each machine, and `libpam-lastlog2` on `debian-clean`. Both packages run `pam-auth-update` when they install, so the installs come before the plants that write the files. `libpam-lastlog2` adds its module to `common-session`, and the plant writes the stock file back.
*   Debian 12 and Ubuntu 22.04 have the module `pam_lastlog.so`. No package of Ubuntu 24.04 has it. The check reads only the line, so it is clean there while a login shows nothing.

The checks of `services` read `unit`, `package_version`, `active_units` or `listening_ports`. Where the second column names a package, the planted machine has it from the snapshot, held, at the version of `plants.toml`. Most packages turn their service on when they are installed. A clean machine has none of these packages, except for `rsync` and `apport`, which the Ubuntu image has. A unit of a check that the table does not name is `not-found` on both machines, and a package that it does not name is `not-installed`.

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `package-ftp-client-absent` | `ftp` installed, which brings `tnftp` | `package_version` of `ftp` and `tnftp`: the version | `not-installed` (on Ubuntu, both removed) |
| `package-nis-client-absent` | `nis` installed, which brings `ypbind-mt` | `package_version` of `nis` and `ypbind-mt`: the version | `not-installed` |
| `package-rsh-client-absent` | Ubuntu 24.04: `rsh-redone-client` installed. Debian 12 and Ubuntu 22.04: `rsh-client` installed. Debian 13: a stand-in `dpkg` entry of `rsh-client` | `package_version` of the package: the version | `not-installed` |
| `package-telnet-client-absent` | `telnet` installed, which brings `inetutils-telnet` except on Ubuntu 22.04 | `package_version` of `telnet` and, where it is installed, `inetutils-telnet`: the version | `not-installed` (on Ubuntu, both removed) |
| `service-avahi-off` | `avahi-daemon` | `unit` of `avahi-daemon.service` and `avahi-daemon.socket`: `enabled active` | `not-found` |
| `service-bluetooth-off` | `bluez` | `unit bluetooth.service`: `enabled inactive`, because the machine has no Bluetooth device | `not-found` |
| `service-cups-off` | `cups-daemon` | `unit` of `cups.service` and `cups.socket`: `enabled active` | `not-found` |
| `service-dhcp-server-off` | `kea-dhcp4-server` | `unit kea-dhcp4-server.service`: `enabled active` | `not-found` |
| `service-dns-server-off` | `bind9` | `unit named.service`: `enabled active` | `not-found` |
| `service-dnsmasq-off` | `dnsmasq` with `port=0`, because `named` has port 53 | `unit dnsmasq.service`: `enabled active` | `not-found` |
| `service-ftp-server-off` | `vsftpd` | `unit vsftpd.service`: `enabled active` | `not-found` |
| `service-inetd-off` | `inetutils-inetd` | `unit` of `inetutils-inetd.service` and of its alias `inetd.service`: `enabled inactive`. On Debian 12 and Ubuntu 22.04, `inetutils-inetd.service` is `generated active` and there is no alias | `not-found` |
| `service-ldap-server-off` | `slapd` | `unit slapd.service`: `enabled active` (Debian 13), `generated active` (the others) | `not-found` |
| `service-mail-imap-off` | `dovecot-imapd` | `unit dovecot.service`: `enabled active`. `unit dovecot.socket`: `disabled inactive` | `not-found` |
| `service-mta-local-only` | `postfix`, which listens on every address after an unattended install | `listening_ports`: a line with `tcp 25 non-local` | No line for port 25, 465 or 587 |
| `service-nfs-server-off` | `nfs-kernel-server` | `unit nfs-server.service`: `enabled active` | `not-found` |
| `service-nis-server-off` | `ypserv`, with a NIS domain in `/etc/defaultdomain`, and its unit turned on | `unit ypserv.service`: `enabled active` | `not-found` |
| `service-rpcbind-off` | `rpcbind` | `unit` of `rpcbind.service` and `rpcbind.socket`: `enabled active` | `not-found` |
| `service-rsync-server-off` | `rsync`, with its unit turned on. It does not start without `/etc/rsyncd.conf` | `unit rsync.service`: `enabled inactive` | `not-found` (Debian), `disabled inactive` (Ubuntu, whose image has the package) |
| `service-samba-off` | `samba` | `unit` of `smbd.service` and `nmbd.service`: `enabled active`. `unit samba-ad-dc.service`: `not-found` (Debian 13), `masked inactive` (Ubuntu 22.04), `enabled inactive` (the others) | `not-found` |
| `service-snmp-off` | `snmpd` | `unit snmpd.service`: `enabled active` | `not-found` |
| `service-ssh-active` | Not planted: the tool signs in through it | `unit ssh.service`: `enabled active`. On Ubuntu 24.04 `disabled active`, because `ssh.socket` starts it | The same |
| `service-telnet-server-off` | `inetutils-telnetd`, with a socket unit on port 23 that the range writes | `unit inetutils-telnetd.socket`: `enabled active` | `not-found` |
| `service-tftp-server-off` | `tftpd-hpa` | `unit tftpd-hpa.service`: `enabled active` (Debian 13), `generated active` (the others) | `not-found` |
| `service-web-proxy-off` | `squid`, with `shutdown_lifetime 1 seconds` in `/etc/squid/conf.d/seawall-range.conf`. By default, Squid takes about 31 seconds to stop, and each restart of the machine waits for it | `unit squid.service`: `enabled active` | `not-found` |
| `service-web-server-off` | `nginx` | `unit nginx.service`: `enabled active` | `not-found` |
| `service-x-display-manager-off` | `lightdm` with no seat, because the machine has no X server | `unit lightdm.service`: `enabled active` (Debian), `indirect active` (Ubuntu) | `not-found` |
| `package-prelink-absent` | Ubuntu: `prelink` installed. Debian: a stand-in `dpkg` entry | `package_version prelink`: the version | `not-installed` |
| `service-failed-units` | `seawall-range-failed.service`, which runs `/bin/false` | `active_units`: a line of that service with `failed` | No line with `failed` |
| `service-restart-loop` | `seawall-range-restart.service`, which runs `/bin/false` and restarts every second | `active_units`: a line of that service with more than 5 restarts | No line with more than 5 restarts |
| `package-ldap-client-absent` | `ldap-utils` installed | `package_version ldap-utils`: the version | `not-installed` |
| `package-talk-absent` | `talk` installed | `package_version talk`: the version | `not-installed` |
| `service-apport-off` | A stand-in unit that runs `/bin/true`. On Ubuntu, `systemd-coredump` of `boot-coredump-storage-off` removes the crash reporter of the image | `unit apport.service`: `enabled active` | `masked inactive` (Ubuntu), `not-found` (Debian) |
| `service-autofs-off` | `autofs` | `unit autofs.service`: `enabled active` | `not-found` |
| `service-ctrl-alt-del-off` | The default of the image, unmasked | `unit ctrl-alt-del.target`: `disabled inactive` | `masked inactive` |
| `service-kdump-off` | `kdump-tools` | `unit kdump-tools.service`: `enabled active` | `not-found` |

The checks of `logging` have these plants. No plant restarts journald or rsyslog, because the facts read the files. A restarted rsyslog also opens the port of a planted input. A package with a file in `/etc/rsyslog.d`, such as `ufw` or `postfix`, restarts rsyslog through a trigger of dpkg. So every package call of `plants.sh` comes before the first planted file in that folder, and a unit test checks this. On Debian 12, rsyslog and `inetutils-inetd` must be in the same `apt` call. Without rsyslog in the call, `apt` installs `inetutils-syslogd` with `inetutils-inetd`, and a later install of rsyslog removes it. `/dev/log` is then missing until a reboot. A package outside the one call of `plants.sh` keeps the order of `range/plants.toml`, so the plant of `logging-rsyslog-active` also stands before the one of `service-inetd-off`.

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `logging-rsyslog-active` | rsyslog disabled but still running. Debian installs the package first | `unit rsyslog.service`: `disabled active` | `not-found` (Debian), `enabled active` (Ubuntu) |
| `logging-journal-remote-off` | Stand-in units with the names of the package `systemd-journal-remote`. The socket listens on `127.0.0.1:19532` | `unit systemd-journal-remote.socket`: `enabled active` | `not-found` |
| `logging-rsyslog-no-listen` | An `imtcp` input in `/etc/rsyslog.d/zz-seawall-range-imtcp.conf` | `config_value rsyslog input_imtcp`: `present` | `unset` |
| `logging-forward-to-syslog` | `ForwardToSyslog=no` in a drop-in of journald, beside the running rsyslog | `config_value journald ForwardToSyslog`: `no` | `yes` from the `syslog.conf` of the image (Debian 13, Ubuntu 24.04), `unset` (Debian 12, Ubuntu 22.04) |
| `logging-journald-active` | Not planted: a stopped journal hides the logs of the range | `unit systemd-journald.service`: `static active` | The same |
| `logging-journald-persistent` | `Storage=volatile` in a drop-in of journald | `config_value journald Storage`: `volatile` | `unset` |
| `logging-remote-host` | A drop-in that holds only a comment, so no host is set | `config_value rsyslog action_forward` and `config_value journal_upload URL`: `unset` | `URL` of `journal_upload` is `http://192.0.2.10:19532` (Debian), `action_forward` is `present` (Ubuntu) |
| `logging-rsyslog-file-mode` | `$FileCreateMode 0644` in a drop-in of rsyslog. On Ubuntu, the drop-in also has a file action, because the packaged file actions come before it | `config_value rsyslog $FileCreateMode`: `0644` | `unset` (Debian), `0640` (Ubuntu) |
| `logging-journald-compress` | `Compress=no` in a drop-in of journald | `config_value journald Compress`: `no` | `unset` |
| `logging-logrotate-present` | `logrotate.timer` disabled and stopped. Debian installs the package first | `unit logrotate.timer`: `disabled inactive` | `enabled active`. The clean Debian machines install logrotate too |

The drop-ins of journald are `/etc/systemd/journald.conf.d/zz-seawall-range-<key>.conf`. They sort after the `syslog.conf` of Debian 13 and Ubuntu 24.04, and the last value wins. The address of `logging-remote-host` is one for documentation. Nothing loads the drop-in, so no log leaves the machine.

rsyslog writes `/var/log/auth.log` and `/var/log/syslog` on a planted Debian machine. The plants of `files-auth-log` and `files-syslog` come later and write both files again with their own mode.

A reboot stops the disabled rsyslog, and then `logging-forward-to-syslog` is `clean` on the machine. After `firewall-persist` or `validation`, start a new range with `down.sh` and `up.sh` before you run `full-check` again.

The checks of `time` have these plants. No machine has chrony, because its package and systemd-timesyncd exclude each other:

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `time-daemon-active` | `systemd-timesyncd.service` stopped and masked | `unit chrony.service`: `not-found`, and `unit systemd-timesyncd.service`: `masked inactive` | `not-found` and `enabled active` |
| `time-chrony-user` | `/etc/chrony/chrony.conf` with `user root` | `config_value chrony user`: `root` | `unset` |
| `time-servers-set` | A drop-in of systemd-timesyncd that holds only a comment, so no server is set | `config_value timesyncd NTP` and `config_value chrony server`: `unset`, and `unit chrony.service`: `not-found` | `NTP` has the servers that the image has in `FallbackNTP` |
| `time-synchronised` | The masked daemon of `time-daemon-active` | `time_sync`: `ntp=no`. `synced` can still be `yes` | `ntp=yes synced=yes local_rtc=no` |
| `time-chrony-maxpoll` | Only with the variant `two-time-daemons` | `config_value chrony maxpoll`: `12`, and `unit chrony.service`: `enabled active` | `unset` and `not-found` |
| `time-one-daemon` | Only with the variant `two-time-daemons` | `unit chrony.service` and `unit systemd-timesyncd.service`: `enabled active` | `not-found` and `enabled active` |
| `time-rtc-utc` | `/etc/adjtime` with `LOCAL`. The machines have the time zone UTC, so the time stays the same | `time_sync`: `local_rtc=yes` | `local_rtc=no` |

The checks of `mounts` need folders that are mounts of their own, and the images have few. So the plants make them on each clean and planted machine:

| Folder | Planted machine | Clean machine |
| --- | --- | --- |
| `/var`, `/home` | A mount from the second disk without `nodev` and `nosuid` | The same mount with both options |
| `/var/log`, `/var/log/audit`, `/var/tmp`, `/tmp` | A mount from the second disk without `nodev`, `nosuid` and `noexec` | The same mount with the three options |
| `/dev/shm` | The mount of systemd, with the line `tmpfs /dev/shm tmpfs defaults 0 0` in `/etc/fstab`, which takes `nosuid` and `nodev` away | The same mount, with `defaults,nodev,nosuid,noexec` in the line |

The second disk has one ext4 file system, mounted at `/mnt/seawall-disk2`, with a folder for each mount. The plant script copies the files of a folder there. It then adds a bind line to `/etc/fstab` and mounts the copy over the folder. So the mounts come back after a reboot.

During the copy of `/var` and `/var/log`, the script stops rsyslog and snapd, and journald writes to memory. These plants run first, because a later mount hides the files that another plant wrote. The script stops when the disk is missing, when a copy fails three times, or when `/etc/fstab` has another line for the folder.

The checks of `audit` have these plants. The rules file comes before the package `auditd`, because the start of the package loads it. A clean machine starts auditd again after its settings are written. So only root can open the log files that auditd makes later. These settings stop the services of the machine when less than 75 MB is free on the second disk. The disk has 4 GiB. A planted machine keeps the settings that auditd had when its package was installed.

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| The 17 checks `audit-rules-<set>`, such as `audit-rules-cron` | auditd runs, without a rule of any set | `audit_ruleset` and `audit_ruleset_persisted` of the set: `missing <n>`, with the number of its rules | `complete`. All rules are in `/etc/audit/rules.d/zz-seawall-range.rules` |
| `audit-rules-immutable` | The package `auditd`, with no rule that locks the others | `audit_status`: `1 1 8192` | `2 1 8192`, from `-e 2` in the last line of the rules file |
| `audit-space-left-action` | `/etc/audit/auditd.conf` with the value of the package | `config_value auditd space_left_action`: `syslog`, and `file_meta sendmail`: `link 0777 root root`, from postfix | `single` and `absent` |
| `audit-admin-space-left-action` | The same file, with the value of the package | `config_value auditd admin_space_left_action`: `suspend`, `admin_space_left`: `50`, and `space_left`: `75` | `single`, `50` and `75` |
| `audit-disk-full-action`, `audit-disk-error-action` | The same file, with the values of the package | `config_value` of `auditd disk_full_action` and `auditd disk_error_action`: `suspend` | `halt` |
| `audit-max-log-file` | The same file, with `max_log_file = 1` | `config_value auditd max_log_file`: `1`, and `write_logs`: `yes` | `32` and `yes` |
| `audit-max-log-file-action` | The same file, with `max_log_file_action = ignore` | `config_value auditd max_log_file_action`: `ignore`, and `num_logs`: `5` | `keep_logs` and `5` |
| `audit-conf-perms` | `/etc/audit/auditd.conf` with mode 0644 | `glob_meta audit_conf`: `/etc/audit/auditd.conf file 0644 root root`, and a line for each other file and folder of the package. Debian 13 has two more files, `audisp-filter.conf` and `plugins.d/filter.conf` | Mode 0640 for each file and 0750 for each folder. The rules file comes before the package and makes `/etc/audit` and `rules.d` with mode 0755, which the package keeps. So the clean machine sets both modes |
| `audit-log-dir-perms` | `/var/log/audit` with mode 0755 | `file_meta var_log_audit`: `directory 0755 root adm`, and `config_value auditd log_file`: `/var/log/audit/audit.log` | `directory 0700 root root`, and the same path |
| `audit-log-files-perms` | `/var/log/audit/audit.log` with mode 0644 | `glob_meta audit_logs`: `/var/log/audit/audit.log file 0644 root adm`, and the same `log_file` | `file 0600 root root`, and the same path |
| `audit-tools-perms` | `/sbin/auditctl` with mode 0757 | `glob_meta audit_tools`: `/sbin/auditctl file 0757 root root`, and a line for each other tool of the release. Debian 13 has no `autrace`, and only Debian 13 has `audisp-filter`. Debian 13 and Ubuntu 24.04 have `audisp-af_unix` | Mode 0755 for each tool |
| `audit-aide-scheduled` | The packages `aide` and `aide-common`, with `dailyaidecheck.timer` disabled and stopped. Not on Ubuntu 22.04, where the check does not run | `unit dailyaidecheck.timer`: `disabled inactive`, and `file_meta aide_db`: `absent` | `enabled active`, and `file 0600 root root` from a file that the plant writes |
| `audit-aide-audit-tools` | `/etc/aide/aide.conf.d/90_seawall_range` with only a comment | `config_value aide /usr/sbin/auditctl`: `unset` | `present`, from a line for `/usr/sbin/auditctl` in that file |
| `audit-installed` | Only with the variant `no-audit` | `audit_status`: `not-installed` | `2 1 8192` |
| `audit-active` | Only with the variant `no-audit` | `unit auditd.service`: `masked inactive`, `audit_status`: `not-installed`, and `config_value` of `auditd write_logs` and `auditd local_events`: `yes` | `enabled active`, `2 1 8192` and the same two values |
| `audit-aide-installed` | Only with the variant `no-audit` | `package_version aide`: `not-installed` | The version |
| `audit-boot-enabled`, `audit-backlog-limit` | Not planted: they need a boot with other kernel parameters | `kernel_cmdline` of `audit` and `audit_backlog_limit`: `absent` | `absent` too, so both are a finding there |

The versions of the packages:

| Release | `auditd` | `aide` and `aide-common` |
| --- | --- | --- |
| Debian 13 | `1:4.0.2-2+deb13u1` | `0.19.1-2+deb13u6` |
| Debian 12 | `1:3.0.9-1` | `0.18.3-1+deb12u5` |
| Ubuntu 24.04 | `1:3.1.2-2.1ubuntu0.1` | `0.18.6-2ubuntu0.1` |
| Ubuntu 22.04 | `1:3.0.7-1ubuntu0.1` | `0.17.4-1ubuntu0.2`, only `aide` |

On Ubuntu 22.04, `aide-common` can bring a mail server. So the plant installs only `aide` there and writes `/etc/aide/aide.conf` itself. On a clean machine of the other releases, a drop-in moves the date of `dailyaidecheck.timer` to 2099, because a run without a real database leaves a failed unit.

auditd sets the modes of `/var/log/audit` and of its log file at each start. After a reboot, `audit-log-dir-perms` is `clean` on a planted machine, so start a new range before you run `full-check` again. The case `validation` puts both planted modes back after its reboot.

The checks of `cron` read the files, the folders and the unit of scheduled jobs:

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `cron-active` | `cron.service` disabled and stopped. On Debian, the plant installs the package `cron` first | `unit cron.service`: `disabled inactive` | `not-found` (Debian), `enabled active` (Ubuntu) |
| `at-allow-exists` | The package `at`, which brings `/etc/at.deny`. Debian: no `/etc/at.allow`. Ubuntu: `/etc/at.allow` with the group `root`, so `at` cannot read it | `file_meta at_allow`: `absent` (Debian), `file 0640 root root` (Ubuntu), `package_version at`: the version, and `glob_meta at_files` as in the next row | `file 0640 root daemon`, `not-installed`, and `glob_meta at_files` as in the next row |
| `at-files-perms` | `/etc/at.deny` with mode 0666 | `glob_meta at_files`: `/etc/at.deny file 0666 root daemon`. On Ubuntu, the line `/etc/at.allow file 0640 root root` comes before it | The lines `/etc/at.allow file 0640 root daemon` and `/etc/at.deny file 0640 root daemon` |
| `cron-allow-perms` | `/etc/cron.allow` with mode 0666 | `file_meta cron_allow`: `file 0666 root root` | `file 0640 root root` |
| `cron-crontab-perms` | `/etc/crontab` with mode 0644 | `file_meta crontab`: `file 0644 root root` | `absent` (Debian), `file 0600 root root` (Ubuntu) |
| `cron-d-perms` | `/etc/cron.d` with mode 0755 | `file_meta cron_d`: `directory 0755 root root` | `directory 0700 root root` |
| `cron-daily-perms` | `/etc/cron.daily` with mode 0755 | `file_meta cron_daily`: `directory 0755 root root` | `directory 0700 root root` |
| `cron-hourly-perms` | `/etc/cron.hourly` with mode 0755 | `file_meta cron_hourly`: `directory 0755 root root` | `absent` (Debian), `directory 0700 root root` (Ubuntu) |
| `cron-monthly-perms` | `/etc/cron.monthly` with mode 0755 | `file_meta cron_monthly`: `directory 0755 root root` | `absent` (Debian), `directory 0700 root root` (Ubuntu) |
| `cron-weekly-perms` | `/etc/cron.weekly` with mode 0755 | `file_meta cron_weekly`: `directory 0755 root root` | `directory 0700 root root` |

The Debian images have no `cron`. So a clean Debian machine has no `/etc/crontab`, `/etc/cron.hourly` or `/etc/cron.monthly`. On a planted Debian machine, the package `cron` brings them with its dependency `cron-daemon-common`.

The checks of `sysctl` read `sysctl` and `sysctl_persisted` of one key. For each key, the plant sets the running value and writes the same value to `/etc/sysctl.d/zz-seawall-range-<key>.conf`, so both facts have it:

| Check | Key | Planted machine | Clean machine |
| --- | --- | --- | --- |
| `sysctl-tcp-syncookies` | `net.ipv4.tcp_syncookies` | `0` | `1` |
| `sysctl-aslr-full` | `kernel.randomize_va_space` | `0` | `2` |
| `sysctl-bpf-jit-harden` | `net.core.bpf_jit_harden` | `0` | `2` |
| `sysctl-dmesg-restrict` | `kernel.dmesg_restrict` | `0` | `1` |
| `sysctl-kexec-off` | `kernel.kexec_load_disabled` | `0` and `unset` | `1` |
| `sysctl-kptr-restrict` | `kernel.kptr_restrict` | `0` | `1` |
| `sysctl-protected-fifos` | `fs.protected_fifos` | `0` | `1` |
| `sysctl-protected-hardlinks` | `fs.protected_hardlinks` | `0` | `1` |
| `sysctl-protected-regular` | `fs.protected_regular` | `0` | `2` |
| `sysctl-protected-symlinks` | `fs.protected_symlinks` | `0` | `1` |
| `sysctl-ptrace-scope` | `kernel.yama.ptrace_scope` | `0` | `1` |
| `sysctl-suid-dumpable-off` | `fs.suid_dumpable` | `1` | `0` |
| `sysctl-unprivileged-bpf-off` | `kernel.unprivileged_bpf_disabled` | `0` | `2` |
| `sysctl-ipv4-all-log-martians` | `net.ipv4.conf.all.log_martians` | `0` | `1` |
| `sysctl-ipv4-default-log-martians` | `net.ipv4.conf.default.log_martians` | `0` | `1` |
| `sysctl-icmp-bogus-ignored` | `net.ipv4.icmp_ignore_bogus_error_responses` | `0` | `1` |
| `sysctl-icmp-broadcasts-ignored` | `net.ipv4.icmp_echo_ignore_broadcasts` | `0` | `1` |
| `sysctl-ipv4-all-accept-redirects-off` | `net.ipv4.conf.all.accept_redirects` | `1` | `0` |
| `sysctl-ipv4-all-rp-filter` | `net.ipv4.conf.all.rp_filter` | `0` | `1` |
| `sysctl-ipv4-all-secure-redirects-off` | `net.ipv4.conf.all.secure_redirects` | `1` | `0` |
| `sysctl-ipv4-all-send-redirects-off` | `net.ipv4.conf.all.send_redirects` | `1` | `0` |
| `sysctl-ipv4-all-source-route-off` | `net.ipv4.conf.all.accept_source_route` | `1` | `0` |
| `sysctl-ipv4-default-accept-redirects-off` | `net.ipv4.conf.default.accept_redirects` | `1` | `0` |
| `sysctl-ipv4-default-rp-filter` | `net.ipv4.conf.default.rp_filter` | `0` | `1` |
| `sysctl-ipv4-default-secure-redirects-off` | `net.ipv4.conf.default.secure_redirects` | `1` | `0` |
| `sysctl-ipv4-default-send-redirects-off` | `net.ipv4.conf.default.send_redirects` | `1` | `0` |
| `sysctl-ipv4-default-source-route-off` | `net.ipv4.conf.default.accept_source_route` | `1` | `0` |
| `sysctl-ipv4-forwarding-off` | `net.ipv4.ip_forward` | `1` | `0` |
| `sysctl-ipv6-all-accept-ra-off` | `net.ipv6.conf.all.accept_ra` | `1` | `0` |
| `sysctl-ipv6-all-accept-redirects-off` | `net.ipv6.conf.all.accept_redirects` | `1` | `0` |
| `sysctl-ipv6-all-source-route-off` | `net.ipv6.conf.all.accept_source_route` | `1` | `0` |
| `sysctl-ipv6-default-accept-ra-off` | `net.ipv6.conf.default.accept_ra` | `1` | `0` |
| `sysctl-ipv6-default-accept-redirects-off` | `net.ipv6.conf.default.accept_redirects` | `1` | `0` |
| `sysctl-ipv6-default-source-route-off` | `net.ipv6.conf.default.accept_source_route` | `1` | `0` |
| `sysctl-ipv6-forwarding-off` | `net.ipv6.conf.all.forwarding` | `1` | `0` |
| `sysctl-sysrq-off` | `kernel.sysrq` | `1` | `176` |

*   `sysctl-kexec-off` is planted as the image is, because the kernel refuses to write `0` there. Only a reboot clears the `1` of a clean machine, which lives for one run.
*   The two forwarding checks come first, and their files are `zz-seawall-range-0-<key>.conf`. A change of `net.ipv4.ip_forward` sets `net.ipv4.conf.all.accept_redirects` again, so the plants of the redirects must come after it.
*   No plant sets `kernel.unprivileged_bpf_disabled` to `1`, because the kernel keeps that value until a reboot.

The checks of `kmod` read `kmod` of one module. On a clean machine, `/etc/modprobe.d/zz-seawall-range-<module>.conf` has the lines `install <module> /bin/false` and `blacklist <module>`, and the value is `not-loaded disabled`. A planted machine loads the module when the kernel of its image has it. Where the kernel does not have it or has it built in, that file has the line `install <module> /sbin/modprobe --ignore-install <module>` instead:

| Checks | Planted with `modprobe`: `loaded loadable` | Planted with the rule: `not-loaded loadable` |
| --- | --- | --- |
| `kmod-dccp-off`, `kmod-overlay-off`, `kmod-sctp-off`, `kmod-tipc-off`, `kmod-udf-off` | Every release | None |
| `kmod-rds-off`, `kmod-squashfs-off` | Debian | Ubuntu |
| `kmod-usb-storage-off` | Ubuntu | Debian |
| `kmod-bluetooth-off`, `kmod-cramfs-off`, `kmod-firewire-core-off`, `kmod-freevxfs-off`, `kmod-hfs-off`, `kmod-hfsplus-off`, `kmod-jffs2-off` | None | Every release |

The checks of `boot` have these plants:

| Check | Planted machine | Fact and value on a planted machine | Value on a clean machine |
| --- | --- | --- | --- |
| `boot-apt-authenticated` | Debian 12 and Ubuntu 22.04: `APT::Get::AllowUnauthenticated "true"` in `/etc/apt/apt.conf.d/zz-seawall-range-unsigned.conf`. Debian 13: a source with `Trusted: yes` in `/etc/apt/sources.list.d/zz-seawall-range-unsigned.sources`. Ubuntu 24.04: a source with `[allow-insecure=yes]` in `zz-seawall-range-unsigned.list` of the same folder | Debian 12 and Ubuntu 22.04: `apt_setting APT::Get::AllowUnauthenticated`: `true`. Debian 13 and Ubuntu 24.04: `apt_sources_unsigned`: a line that starts with `trusted` or `allow-insecure` | `unset`, and `none` |
| `boot-auto-security-updates` | In `/etc/apt/apt.conf.d/zz-seawall-range-automatic.conf`, `APT::Periodic::Unattended-Upgrade "0"` on Debian 12 and Ubuntu 22.04. On Debian 13 and Ubuntu 24.04, `APT::Periodic::Unattended-Upgrade "1"` and `APT::Periodic::Enable "0"` | `apt_setting APT::Periodic::Unattended-Upgrade`: `0`, or `1` on Debian 13 and Ubuntu 24.04. `apt_setting APT::Periodic::Enable`: `unset`, or `0` on Debian 13 and Ubuntu 24.04. `package_version unattended-upgrades`: the version, because each image has the package | `1`, `unset`, and the version |
| `boot-apt-remove-unused` | `Unattended-Upgrade::Remove-Unused-Dependencies "false"` in `/etc/apt/apt.conf.d/zz-seawall-range-unused.conf` | `apt_setting Unattended-Upgrade::Remove-Unused-Dependencies`: `false` | `true` |
| `boot-grub-password` | A comment line at the end of `/boot/grub/grub.cfg`, because no image has a password | `grub_password`: `unset` | `set`, from a block of `grub.cfg` that GRUB never runs. So a reboot asks for no password |
| `boot-grub-cfg-perms` | `/boot/grub/grub.cfg` with mode 0666 | `file_meta grub_cfg`: `file 0666 root root` | `file 0600 root root` |
| `boot-apparmor-enforce` | The file `/etc/seawall-range/apparmor-sleep`, a profile of `/usr/bin/sleep` in complain mode, which the unit of the next row loads | `apparmor`: field 3 is above 0 | Field 3 is `0`. The images of Debian 13 and Ubuntu 24.04 ship profiles in complain mode, and `seawall-range-apparmor.service` turns them to enforce mode |
| `boot-apparmor-no-unconfined` | `seawall-range-unconfined.service`, which starts `/usr/bin/sleep` and then loads its profile | `apparmor`: field 4 is above 0 | Field 4 is `0` |
| `boot-core-dumps-limited` | `* hard core unlimited` in `/etc/security/limits.d/zz-seawall-range-core.conf` | `limits core`: `unlimited` | `0` |
| `boot-max-logins` | In `/etc/security/limits.d/zz-seawall-range-maxlogins.conf`, `* hard maxlogins 20` on Debian 12 and Ubuntu 22.04, and `* hard maxlogins -5` on Debian 13 and Ubuntu 24.04 | `limits maxlogins`: `20`, or `unlimited` on Debian 13 and Ubuntu 24.04 | `10` |
| `boot-coredump-storage-off` | `systemd-coredump` installed | `package_version systemd-coredump`: the version. `config_value coredump Storage`: `unset` | `not-installed`, and `none` from `/etc/systemd/coredump.conf.d/zz-seawall-range.conf` |
| `boot-console-lock-tool` | The default of the image, without `vlock` | `package_version vlock`: `not-installed` | The version |
| `boot-banner-issue`, `boot-banner-issue-net`, `boot-banner-motd` | The line `Debian GNU/Linux 13` at the end of `/etc/issue`, `/etc/issue.net` and `/etc/motd` | `banner` of `issue`, `issue_net` and `motd`: `os-info` | `no-os-info`. For `motd` on Ubuntu `absent` |

The planted package of `package-below-fixed` is `libde265-0`, the HEVC decoder library. It is in none of the cloud images. It has a security update after the release on each distribution. It depends only on libraries that the images have. Only a planted machine holds it, as it holds each package that a plant installs. A held package is state that a later package check can read. A clean machine needs no hold, because its apt jobs are masked.

The variant `dpkg-unreadable` replaces the plant of `package-below-fixed` on each planted machine. It installs the planted version and then appends a line that is not a `dpkg` field to `/var/lib/dpkg/status`. `dpkg-query` then fails, so the check is `check_failed` with `read_failed`. So is each `package-*` check of `services`, because it reads `package_version` too. `at-allow-exists` reads it for the package `at`, `boot-console-lock-tool` for `vlock`, `boot-coredump-storage-off` for `systemd-coredump`, `sudo-installed` for `sudo` and `audit-aide-installed` for `aide`. These five are `check_failed` as well. `audit-aide-scheduled` and `audit-aide-audit-tools` require `audit-aide-installed`, so they are `not_checked`. `ssh-x11-forwarding-off` reads it for `openssh-server` but stays a finding, because its two `sshd_option` reads prove the finding. `boot-auto-security-updates` reads it for `unattended-upgrades` and stays a finding too, because its `apt_setting` read proves the finding. No apt or `dpkg` command runs on the machine after it.

ufw changes the state that the other firewall plants need. So two variants plant the last two firewall checks, on each planted machine:

*   `ufw-allow-ssh` plants `firewall-ufw-rate-limit`. ufw is on, denies incoming traffic by default and allows port 22 with no limit. `firewall_input` is `ufw drop no no`.
*   `two-managers` plants `firewall-one-manager`. ufw is on as in `ufw-allow-ssh`, beside the table of a clean machine. `firewall_input` is `mixed drop yes no`, so `firewall-ufw-rate-limit` is a finding too.

The Ubuntu images have ufw, and a variant installs it on Debian.

The variant `no-cron-allow` plants `cron-allow-exists` on each planted machine. It removes `/etc/cron.allow`, which the base plant of `cron-allow-perms` writes. So `cron-allow-perms` is clean there.

The variant `os-release-old` plants `boot-os-supported` on each planted machine. It writes `/etc/os-release` with a release past its free support, Debian 10 or Ubuntu 18.04. The checks that name exact releases then write no line, so the target line comes before the finding.

The variant `pam-modules-off` plants `pam-faillock-present` and `pam-pwquality-present` on each planted machine. It writes the stock `common-auth` and `common-password`, which have neither module. The checks of the module settings are then `not_checked` with `requirement_not_met`.

The variant `two-time-daemons` plants `time-one-daemon` and `time-chrony-maxpoll` on each planted machine. A stand-in unit `chrony.service`, which sets no clock, runs beside systemd-timesyncd, and `chrony.conf` has a server line with `maxpoll 12`. The address of that line is one for documentation, and nothing connects to it. On this variant, `time-daemon-active` and `time-servers-set` are clean. `time-synchronised` is clean too, because the start waits for the clock.

The variant `one-file-system` plants the `-separate` checks of `/var`, `/var/log`, `/var/log/audit`, `/var/tmp`, `/home` and `/tmp` on each planted machine. It leaves out the mounts from the second disk, so each of these folders is part of the root file system, as on the image. The checks of their options are then `not_checked` with `requirement_not_met`. On Debian 13, the image mounts `/tmp` in memory. So `/tmp` keeps its base plant there, and `mount-tmp-separate` is clean.

The variant `no-audit` plants `audit-installed`, `audit-active` and `audit-aide-installed` on each planted machine. The package `auditd` is installed, but `/sbin/auditctl` is gone and `auditd.service` is masked. The machine never gets `aide`. The checks that require one of the three are then `not_checked` with `requirement_not_met`.

## The default role

A `default` machine lets the checks read the state of a stock cloud image. With `up.sh --drift`, its packages come from the current archive and not from the snapshot. It differs from the stock image in these ways only:

*   The steps of `helper/install.md`. These are the packages `openssh-server`, `iproute2`, `nftables`, `sudo` and `dbus` from the snapshot, the accounts with the login folders of the two keys, and the sockets of the way in. The accounts are `seawall-read`, `seawall-write`, `seawall-check`, `seawall-files`, `seawall-read-ssh`, `seawall-read-firewall` and `seawall-fix-firewall`. They also add the two public keys, the approvers file, the firewall boot unit, the drop-ins of `nftables.service`, and the helper.
*   `qemu-guest-agent` from the snapshot, for the admin channel.
*   The run's host key in place of the image's own host keys.
*   The package lists and cache of the snapshot under `/var/lib/seawall-range/apt/`, which no apt command of the image reads.

It keeps the image's apt sources, its apt timers, its default account (`debian` or `ubuntu`) and its `PasswordAuthentication` setting. It gets no `10-seawall-range.conf`, no `11-seawall-range-*.conf` and no plant. Its apt timers keep running after `up.sh` returns. So an upgrade from the image's own sources can restart a service during a test. The machine's console log shows such an upgrade. After a failed case, `seawall-range-test` prints the state of `apt-daily-upgrade.service` and `unattended-upgrades.service` on each `default` machine.

## Move a pin

The images and the package versions are pins in `machines.toml`.

*   An image pin is a dated release build, never a daily build. Only the drift tables name daily builds, and they are no pins. A dated build can leave the mirror. If a download in `up.sh` fails, move the pin to the newest release build. Take its SHA-256 from the build's `SHA256SUMS` (Ubuntu), or compute it after the file matches the build's `SHA512SUMS` (Debian).
*   On a clean or planted machine, the provision script replaces the apt sources with the snapshot at `apt_snapshot`. On a default machine, the apt calls of the script install from the same snapshot. The snapshot comes from `snapshot.debian.org` for Debian and `snapshot.ubuntu.com` for Ubuntu. It enables the `main` component, and on Ubuntu also `universe`, which holds `qemu-guest-agent`. On a clean or planted Ubuntu machine it also enables the updates suite of the release, `noble-updates` or `jammy-updates`. The image has libraries from that suite, and `slapd` and `ldap-utils` install only with a library of the same version. The live indexes list only the newest version of a package, so a pin to them breaks at the next update. At the snapshot's time, the release suite holds `planted_version` and the security suite holds `fixed_version`.
*   `codename` is the release name in the sources, such as `trixie` or `noble`. It changes only with a new release. It is optional: without it, the machines of the image read all lists from the snapshot archive.
*   An old `apt_snapshot` makes the starts slower. The normal archive drops a package when it gets a newer version, and that package then comes from the snapshot archive.
*   `apt_snapshot`, `planted_version` and `fixed_version` move together with a new image pin. Pick a snapshot time after the image build, and read both versions from the snapshot's `Packages` indexes. When the release suite of a Debian point release takes the fixed version, the package needs a new choice.
*   The advisory pins are `planted_source`, `advisory_ids`, `kernel_fixed_version`, `kernel_advisory_ids` and `boot_kernel_old`. They move with the image and `apt_snapshot`. `up.sh` checks only their names. Take the advisory ids and the fixed versions from the security data of the distribution: the Debian Security Tracker, or Ubuntu's archive in OSV form. [crates/fetch](../crates/fetch/README.md) downloads both and writes the fixes of each release as JSON.
*   `planted_source` is the source package of `planted_package`, from the snapshot's `Packages` index.
*   `advisory_ids` are the ids that the data gives for `planted_source` at `fixed_version`, with one blank between two ids. Leave out the `TEMP-` ids of the Debian tracker, which are placeholders.
*   `boot_kernel_old` is an older kernel release of the image's flavour, in the form of `uname -r`. `seawall-library advisories-fixture` checks the form. The snapshot must have its package `linux-image-<release>`. No machine boots it (not built yet).
*   `kernel_fixed_version` is a fixed version of the source `linux`. It is above the package version of `boot_kernel_old` and at most the kernel version of the image. `kernel_advisory_ids` are the ids that the data gives for it.
*   The kernel table of `crates/library-tool/tests/advisories_fixture_tests.rs` holds the package version of `boot_kernel_old` and the kernel version of the image. Change it with the pins.
*   The packages `libpam-pwquality` and `libpam-lastlog2` have their versions in `plants.toml` only. When `apt_snapshot` moves, read both from the new `Packages` indexes.
*   A machine installs the package versions of `plants.toml`, not those of `machines.toml`. So the versions in `plants.toml` move with `planted_version` and `fixed_version`. These are the versions of the `install_package` actions and the `values` of `package-below-fixed`, in the base plants and in the variant `dpkg-unreadable`. The versions of the packages of `services` and of `at`, `cron`, `systemd-coredump` and `vlock` come from the same snapshot. Read each of them again from its `Packages` indexes. The version of `systemd-coredump` must be the systemd version of the image. Another version upgrades systemd in the middle of the plants. Then `SEAWALL_BLESS=1 cargo test --locked -p library-tool` rewrites the plant scripts in `crates/library-tool/tests/expected/`, which `SEAWALL_RANGE_PLANTS` copies.
