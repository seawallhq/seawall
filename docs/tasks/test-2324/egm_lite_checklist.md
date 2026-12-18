# Checklist: M0-L Packaging: service units, users, configuration and the install document

Macro task: 01a283af-824e-7d2f-ad43-8a5f654bb26a
Task id: test-2324
Branch: task/test-2324
Review baseline: 3dab3c16ce52301c34e0f825c9ffebc016ad9d83
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (the diagram, the gateway service, the executor service and the roles bullets), "The helper" (the guard delay range of 30 to 3600 seconds), "Record" (the "Secrets" item), CUJ 1 "Install and first check", "Detailed Implementation Plan": "1. Repository root (M0)" (the `README.md` line), "7. `crates/cli/` (M0 to M2)" (the defaults of `init` and `scope check`) and "8. `packaging/` (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions: this task adds no dependency), "Lessons from earlier repositories" (tests use temporary folders and touch no real user, service or system file)

## Goal

Add the systemd units of the gateway and the executor, the `systemd-sysusers` file for the two service users and the two role groups, the configuration file `/etc/seawall/config.toml` with the four settings of the design, and `docs/install.md` with the install layout of the design and the steps that install M0 on a Debian 13 or Ubuntu 24.04 machine.

## Checked on 2026-12-18

*   M0-K (TEST-2323) has merged to `main` (commit aa13d92). The branch starts at 3dab3c1, the head of `origin/main`.
*   `seawall-gatewayd` takes `--socket`, `--record`, `--installation <id>` (the identifier itself, not a file), `--scope`, `--read-key`, and `--operators-group` and `--approvers-group` with the defaults `seawall-operators` and `seawall-approvers` ([crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) `parse_args`). It starts a new record file at `RECORD_FILE_BYTES`, 16 MiB (16777216 bytes), a constant. It reads no configuration file.
*   `seawall init` defaults: `--etc /etc/seawall`, `--keys /var/lib/seawall/keys`, `--record /var/lib/seawall/record`, `--gateway-user seawall-gw`, `--executor-user seawall-exec`. It writes `/etc/seawall/installation`, `/var/lib/seawall/keys/gw/read` and `/var/lib/seawall/keys/exec/write`, and looks up both users first. `scope check` defaults to `/run/seawall/gateway.sock` ([crates/cli/src/main.rs](../../../crates/cli/src/main.rs)).
*   The gateway sets its socket to mode 0666 and decides the role from the caller's user and groups. The evidence writer creates folders with `fs::create_dir` and files with `OpenOptions` and no explicit mode, so the umask of the service sets their modes ([crates/evidence/src/writer.rs](../../../crates/evidence/src/writer.rs)).
*   No executor crate exists. `seawall-executord` and its arguments come with M2 ("6. `crates/executor/` (M2)").
*   Docker 29.10.2 runs on this machine, for the Linux check below.
*   Linux check on 2026-12-18, in `debian:13` (systemd 257, 257.13-1~deb13u1) and `ubuntu:24.04` (systemd 255, 255.4-1ubuntu8.19) containers with the package `systemd` and stub programs: `systemd-sysusers --root=<tmp>` created `seawall-gw` and `seawall-exec` with their own primary groups, home `/var/lib/seawall` and `/usr/sbin/nologin`, and the groups `seawall-operators` and `seawall-approvers`. `systemd-analyze verify` of both units in `/etc/systemd/system/` printed nothing and exited 0 on both. `/etc/sysusers.d/` does not exist on either image, so `docs/install.md` installs the file with `install -D`.

## Decisions the design leaves open

*   Programs: `seawall` and `seawall-gatewayd` go to `/usr/local/bin/`, built with `cargo build --release --locked` and installed with `install -m 0755`. `seawall-executord` goes there too once M2 builds it. `seawall-helper` stays on the targets only, as [helper/install.md](../../../helper/install.md) says.
*   Installed paths: the units go to `/etc/systemd/system/`, `sysusers.conf` to `/etc/sysusers.d/seawall.conf`, `config.toml` to `/etc/seawall/config.toml` (owner root, mode 0644), the scope file is `/etc/seawall/scope.toml` (owner root, mode 0644: host keys and addresses, no secret).
*   Users and groups (`packaging/sysusers.conf`): `u seawall-gw - "Seawall gateway" /var/lib/seawall /usr/sbin/nologin`, the same for `seawall-exec` ("Seawall executor"), `g seawall-operators -` and `g seawall-approvers -`. Each `u` line also makes a group of the user's name, its primary group. The plain `u` form, since `u!` needs systemd 257 and Ubuntu 24.04 has 255. `systemd-sysusers` gives `u` accounts no password.
*   The record folder: `StateDirectory=seawall/record` with `StateDirectoryMode=0750` in the gateway unit, with `User=seawall-gw` and `Group=seawall-operators`, and `UMask=0027`. systemd creates `/var/lib/seawall` as root 0755 and `/var/lib/seawall/record` as `seawall-gw:seawall-operators` 0750, and the record files come out 0640. So members of `seawall-operators` can run the evidence commands, and other local users cannot read the record. An approver who runs the evidence commands is added to `seawall-operators` as well, which `docs/install.md` says. The gateway's process group gives it no role: roles are decided for the caller of the socket.
*   The gateway socket: `RuntimeDirectory=seawall` with `RuntimeDirectoryMode=0755` in the gateway unit, so `/run/seawall/gateway.sock` is where the CLI looks. The gateway sets the socket to 0666 itself and refuses users with no role.
*   The executor socket moves to `/run/seawall-executor/executor.sock`. Two units cannot share one `RuntimeDirectory=`: systemd gives the folder to the user of the unit that starts and removes it when either unit stops, so the gateway, running as `seawall-gw`, and the executor, as `seawall-exec`, need a folder each. The executor unit has `RuntimeDirectory=seawall-executor` and `RuntimeDirectoryMode=0755`. That only `seawall-gw` can connect stays the executor's own check of the caller, as for the gateway. The diagram of "Processes on the tool's machine" changes to the new path.
*   The installation identifier: `seawall-gatewayd` takes the identifier as a value, so the unit reads `/etc/seawall/installation` in a shell: `ExecStart=/bin/sh -c 'read -r id < /etc/seawall/installation && [ -n "$$id" ] && exec /usr/local/bin/seawall-gatewayd --socket /run/seawall/gateway.sock --record /var/lib/seawall/record --installation "$$id" --scope /etc/seawall/scope.toml --read-key /var/lib/seawall/keys/gw/read'`. `$$` is a literal `$` for systemd. A missing or empty file makes the start fail with a non-zero exit, which the journal shows, before `seawall init` has run. `AssertPathExists=/etc/seawall/installation` names the missing file in `systemctl status`.
*   The gateway unit, besides the above: `Description=`, `Documentation=` (the install document), `Wants=` and `After=network-online.target` (the checks use SSH), `Type=simple`, `Restart=on-failure`, `RestartSec=5s`, and `WantedBy=multi-user.target`. Hardening that keeps SSH and the Unix socket working: `NoNewPrivileges=yes`, `ProtectSystem=strict` (the state and runtime folders stay writable), `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `CapabilityBoundingSet=` (empty). No `Wants=` on the executor in M0: the M0 gateway does not call it.
*   The executor unit: the same layout, `User=seawall-exec` and `Group=seawall-exec`, `ExecStart=/usr/local/bin/seawall-executord --socket /run/seawall-executor/executor.sock --write-key /var/lib/seawall/keys/exec/write` [⏳ ACK], no state folder and `UMask=0077`. `docs/install.md` says not to install or enable it until M2 ships `seawall-executord`.
*   `packaging/config.toml`: four keys with a comment line each, in seconds and bytes so that no unit is in a key's value: `guard_delay_seconds = 300` (the helper accepts 30 to 3600), `plan_expiry_seconds = 86400` (24 hours), `record_dir = "/var/lib/seawall/record"`, `record_file_bytes = 16777216` (the gateway's `RECORD_FILE_BYTES`). The design gives no default for the record file size, so the gateway's constant is the default. No program reads the file in M0: the guard delay and the plan expiry serve the fix flow of M2, and the gateway takes its record folder from `--record` and its file size from its constant. The file says so in a header comment, and `docs/install.md` says so too.
*   Drift between the files: a shell test, `scripts/tests/test_packaging.sh`, checks that the values agree, since no program reads the configuration file yet. `scripts/check.sh` runs every shell test in `scripts/tests/`, so it needs no change.

## Targets

- [x] `packaging/seawall-gatewayd.service` (create): the gateway unit of the decisions.
- [x] `packaging/seawall-executord.service` (create): the executor unit of the decisions.
- [x] `packaging/sysusers.conf` (create): the two users and two groups of the decisions, with a comment line that names the install path.
- [x] `packaging/config.toml` (create): the four keys and defaults of the decisions.
- [x] `scripts/tests/test_packaging.sh` (create): reads only the repository files, in a temporary folder of its own for any output. It parses `packaging/config.toml` with `python3` and `tomllib` and checks that it has exactly the four keys, `guard_delay_seconds` 300 and within 30 to 3600, `plan_expiry_seconds` 86400, `record_dir` `/var/lib/seawall/record`, and `record_file_bytes` 16777216 and equal to the gateway's `RECORD_FILE_BYTES = 16 * 1024 * 1024` line. It checks that the `ExecStart=` of the gateway unit passes `--record` with the value of `record_dir`, `--socket /run/seawall/gateway.sock` (the CLI's `DEFAULT_SOCKET`), `--read-key /var/lib/seawall/keys/gw/read` and reads `/etc/seawall/installation`, that `/var/lib/` plus the gateway unit's `StateDirectory=` value equals `record_dir`, that `/run/` plus each unit's `RuntimeDirectory=` value is the folder of its `--socket` path (`seawall` for the gateway, `seawall-executor` for the executor), that the units' `User=` are `seawall-gw` and `seawall-exec` (the CLI's `init` defaults), and that `sysusers.conf` has `u` lines for both users and `g` lines for `seawall-operators` and `seawall-approvers` (the gateway's defaults). It prints `test_packaging: PASS` or the failed check and exits 1. It is shellcheck clean.
- [x] `docs/install.md` (create): what you need (a Debian 13 or Ubuntu 24.04 machine with systemd, the Rust toolchain of `rust-toolchain.toml` to build), the steps in order (build and install the programs, install `sysusers.conf` and run `systemd-sysusers`, install `config.toml`, run `sudo seawall init`, write the scope file, install and start the gateway unit, add users to the role groups and log in again, prepare each target with [helper/install.md](../../../helper/install.md), run `seawall scope check`), the layout of the design as a table (path, owner and mode, what it holds), that no program reads `config.toml` in M0, and that the executor unit waits for M2. The steps that write under `/etc`, `/usr/local/bin` and `/var/lib`, and `seawall init`, which sets owners, run with `sudo`. User-facing: it gets the writing audit of the test plan.
- [x] [README.md](../../../README.md) "State of the project" (modify, rule 18): the line "This file has no install steps..." points to `docs/install.md` instead. User-facing: it gets the writing audit of the test plan.
- [x] [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (modify, rule 18): the diagram shows `/run/seawall-executor/executor.sock`.
- [x] [seawall.md](../../designs/seawall.md) "8. `packaging/` (M0)" (modify, rule 18): the programs and installed paths, the users and groups, the record folder's owner, group and mode, the two runtime folders, how the unit passes the installation identifier, the four keys of `config.toml` with the record file size default of 16 MiB and that no program reads it in M0, and a line for `scripts/tests/test_packaging.sh`.
- [x] [seawall.md](../../designs/seawall.md) CUJ 1 "Install and first check" (modify, rule 18): it names `docs/install.md` for the tool's machine, next to `helper/install.md`.
- [x] Linux check before the diff review: in `debian:13` and `ubuntu:24.04` containers (Docker) with the package `systemd` installed, and stub executables at `/usr/local/bin/seawall-gatewayd` and `/usr/local/bin/seawall-executord`, run `systemd-sysusers --root=<tmp> packaging/sysusers.conf` and check `<tmp>/etc/passwd` and `<tmp>/etc/group` for both users with their own primary groups, `nologin` and the two role groups. Copy the units to `/etc/systemd/system/`, run `systemd-sysusers` on the file, and run `systemd-analyze verify` on both units: no error or warning about an unknown directive or a bad value. Record the result, the systemd versions and the date under "Checked on", and replace the unverified tag below with the checked fact when both pass.
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `scripts/tests/test_packaging.sh` passes on macOS and in `scripts/check.sh`. Changing any of the checked values in a scratch copy makes it fail (checked once by hand during exec).
*   `shellcheck scripts/tests/test_packaging.sh` and `scripts/check_docs.py` pass.
*   Writing audit (AGENTS.md rule 18) of `docs/install.md` and `README.md`: the better-writing, no-ai-slop (detect, then edit) and humanizer skills, in that order. The findings and changes go per document and skill under `## Writing audit` in this checklist.
*   The Linux check above passes on Debian 13 and Ubuntu 24.04.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Unverified blind-spot risks

*   Checked on 2026-12-18: systemd 257 (Debian 13) and 255 (Ubuntu 24.04) accept the directives of both units and the `u` and `g` lines with no warning (see "Checked on").
*   [⏳ ACK] The executor's arguments, `--socket` and `--write-key`, are not designed yet. The M2 executor task takes them or changes the unit and `docs/install.md` in its own change. Until then the unit is not enabled.

## Pre-review exclusions

*   A start of the gateway under systemd with a real installation, roles tested through the socket, and `scope check` against a target belong to the range tests (`range/`), which need virtual machines.
*   `packaging/seawall-retest.service` and `packaging/seawall-retest.timer` are M2.
*   Reading `config.toml` in any program, and a `--config` option, belong to the tasks of M2 that use the guard delay and the plan expiry.
*   A Debian package or another installer is not in the design. The install is by hand, as `docs/install.md` gives it.
*   `seawall uninstall` is M2.

Spec review: required

## Writing audit

*   `docs/install.md`, better-writing (task class, 20 words): six sentences over 20 words were split, and the four settings of `config.toml` became a list. "Do not install" became "Never install", the prohibition form.
*   `docs/install.md`, no-ai-slop (detect, then edit): no binary contrast, staged opener, kicker, puffery or filler word found. No change.
*   `docs/install.md`, humanizer: plain reference prose with no listed pattern. No change.
*   `README.md`, better-writing: the new line of 21 words was split into two sentences.
*   `README.md`, no-ai-slop: no pattern in the changed line. No change.
*   `README.md`, humanizer: no pattern in the changed line. No change.

## Code-review fixes

*   Triage item 1, `tomllib` needs Python 3.11: `scripts/tests/test_packaging.sh` now fails with a clear message when `python3` is older than 3.11, and AGENTS.md "Before you begin" names Python 3.11 or later.
*   Triage item 4, the `--read-key` pattern: it now ends in the closing `'` of the `sh -c` string, so a longer key path fails the test.
*   Triage items 2 and 3 are follow-ups in `followups.md`.

## Handoff

*   Step done: code-review fixes (triage items 1 and 4).
*   Head: the commit "fix: code-review fixes of TEST-2324" on task/test-2324. Last reviewed head: 70a502cf51d2c0a432449cb66d945f47f681c839.
*   Next: fix-diff review round 2 of `git diff 70a502cf51d2c0a432449cb66d945f47f681c839`.
*   Read: docs/tasks/test-2324/egm_lite_checklist.md ("## Code-review fixes"), docs/tasks/test-2324/code-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
