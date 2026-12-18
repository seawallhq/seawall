# Checklist: M0-M M0 documents: answers, threat model and dependencies

Macro task: 01a283af-8335-7407-81d6-826a222983ea
Task id: test-2325
Branch: task/test-2325
Review baseline: 3dab3c16ce52301c34e0f825c9ffebc016ad9d83
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Open Questions" (Q1), "The helper", "Closed lists", "Processes on the tool's machine" (the gateway, roles, scope file and `scope_check` bullets), "Threat model", "Record", "Test range", "Questions that M0 answers", "Dependencies", "Milestones" (the M0 pass condition), "9. `range/` (M0)" and "10. `docs/`". [range/README.md](../../../range/README.md) "Reach the machines" and "What is planted where". [helper/install.md](../../../helper/install.md) sections 4 and 5, "The step types" and "The saved states, the lock and the timers"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions), "Lessons from earlier repositories" (keep tests away from real servers, user SSH keys and virtual machines outside their own names)

## Goal

Write the three documents that close M0: `docs/m0-answers.md` answers each question of "Questions that M0 answers", `docs/threat-model.md` gives the operator the threat model of the design with the M0 facts behind it, and `docs/dependencies.md` lists every library with its checked version. A run on the range shows the M0 pass condition of "Milestones": the helper's four modes work on both distributions, and the record that the gateway writes passes `scripts/verify_chain.py`, which rejects a copy with one edited line.

## Checked on 2026-12-18

*   The three tasks that this one depends on have merged to `main`: M0-G (TEST-2319, 720e4f9), M0-H (TEST-2320, 95dd61f) and M0-K (TEST-2323, aa13d92). The branch starts at `origin/main` 3dab3c16ce52301c34e0f825c9ffebc016ad9d83.
*   The facts for the answers are in the records of merged tasks: "Fact commands for docs/m0-answers.md" in [test-2318](../test-2318/egm_lite_checklist.md) (each fact on Debian 13 and Ubuntu 24.04, the permission rule against unexpected input), "Step commands and the guard for docs/m0-answers.md" in [test-2319](../test-2319/egm_lite_checklist.md) (each step type and its reverse, the guard, the lock, the known limits) and "Range facts for docs/m0-answers.md" in [test-2320](../test-2320/egm_lite_checklist.md) (the range host, what the range needs, the provisioning). The open follow-ups of [test-2318](../test-2318/followups.md) and [test-2319](../test-2319/followups.md) name the gaps that those runs left, such as `account_lock` locking the password only.
*   The facts of test-2318 and test-2319 come from `debian:13` and `ubuntu:24.04` containers, not from the range. The range run of test-2320 ran `inspect` only, before the helper had `apply`, `confirm` and `reverse`. No run yet shows the four modes on the range machines, or the gateway writing the record against them.
*   [range/scope.toml](../../../range/scope.toml) names the address of each target `address`. The gateway's scope file reader ([crates/gateway/src/scope.rs](../../../crates/gateway/src/scope.rs), `RawTarget` with `deny_unknown_fields`) and the design ("Processes on the tool's machine", "Scope file") name it `host`. So `<range dir>/run/scope.toml` from `range/up.sh` is `scope_file_invalid` for the gateway, and the M0 pass condition cannot hold on the range until the key is renamed. `range/up.sh` copies every line except `host_key = ""` as it is, so it needs no change.
*   `seawall-gatewayd` reads the caller's user and groups only on Linux (`#[cfg(target_os = "linux")]` in [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs)), so the gateway of the range run runs on Linux. The build machine is macOS arm64 with Docker (`aarch64` Linux containers).
*   The range machines have no account with a root login: only `seawall-read` and `seawall-write`, each limited by `restrict,command=...` and the permission rule. So the range run reaches the helper through those two accounts only, as the tool does.
*   The Dependencies table of the design names nine needs. `Cargo.lock` holds the versions of the table: `russh` 0.66.2, `tokio` 1.54.2, `sha2` 0.11.3, `serde` 1.0.230, `serde_json` 1.0.157, `toml` 1.2.3, `clap` 4.6.10, `ssh-key` 0.7.0, `rand` 0.10.5 and `nix` 0.32.0 (with `nix` 0.31.4 from `russh-cryptovec`). Every row says "Yes" under "Checked that it exists". The question "confirmation of the two not yet checked" dates from when `toml` and `clap` said "No": TEST-2322 and TEST-2323 checked them.
*   No checklist of a merged task holds the smallest machine that runs the tool. The range run measures it.
*   The range settings file on this machine holds `SEAWALL_RANGE_HOST`, `SEAWALL_RANGE_USER` and `SEAWALL_RANGE_DIR`. Tracked text writes `<range host>`, `<range user>`, `<range dir>` and "the range settings file", never the values or the file's location.

## Decisions the design leaves open

*   `docs/threat-model.md` restates the design's "Threat model" table word for word in meaning and adds, for the operator: what the tool protects and from whom, the trust boundaries (the gateway socket and its two groups, the executor socket that only `seawall-gw` can open, the two SSH keys with `restrict,command=`, the permission rule, the helper's argument checks, the host-key pin, the helper checksum, the record chain and the anchor), and the limits that the M0 runs found (the guard does not survive a reboot of the target, a reverse that the timer starts waits at most 60 seconds for the lock, `account_lock` locks the password only so a key login to the account still works, the firewall step lives in the running ruleset only, the record can be rewritten after the last anchor stored off the machine). It says which parts exist in M0 (the helper, the gateway with `scope_check`, the record, the command line) and which come later (the executor and the fix flow, M2). The design stays the source: the document links to the design's section, and a conflict is a defect of the document.
*   `docs/dependencies.md` has one row for each library of the design's table, and the indirect pulls that `deny.toml` names: the need, the crate, the version in `Cargo.lock`, the features, the crates that use it, the license that `cargo deny` accepts, and the newest stable release on crates.io on the check date. When a newer release than the locked version exists, the document records it and `followups.md` holds the update: this task changes no `Cargo.toml` or `Cargo.lock`, so rule 20 does not apply to it. It also lists the tools outside Cargo that the M0 code uses on a target (`sudo`, OpenSSH, `nftables`, `iproute2`, `systemd`, `dpkg`, `passwd`, `flock`, `sha256sum`) and on the range host (QEMU, OVMF, dosfstools, mtools), with the versions that the runs saw, and the two images and the apt snapshot of [range/machines.toml](../../../range/machines.toml) by reference.
*   `docs/m0-answers.md` has one section for each of the six questions, in the design's order, each with the date and the place of the run that answers it (a container of test-2318 or test-2319, the range run of test-2320, or the range run of this task). Where a container answer and the range run differ, the range run wins and the difference is written down.
*   The smallest machine that runs the tool: the peak resident memory (`VmHWM` of `/proc/<pid>/status`) of `seawall-gatewayd` during a `scope_check` of the four range targets, the sizes of the release binaries, and the disk used by the record lines of the run. The answer says that the executor and the checks of M1 and M2 are not built yet, so it is the M0 figure and a later milestone measures again. The figures come from an `aarch64` Linux container on the macOS build machine: `docs/m0-answers.md` names the architecture and the build of each figure, and says that an `x86_64` build can differ. The machine for the range comes from test-2320 ("Range facts").
*   The gateway of the range run runs in a `rust:1.100.1` container on the build machine, with the worktree mounted read-only and `CARGO_TARGET_DIR` outside it. The container creates the groups `seawall-operators` and `seawall-approvers`, a user `seawall-gw` that runs `seawall-gatewayd` and owns the record, as the design gives it, and a user in the operators group, who runs `seawall scope check`. It reaches the range through the tunnel of [range/README.md](../../../range/README.md) "Reach the machines", which runs on the build machine. The run's scope file has `host = "host.docker.internal"` instead of `127.0.0.1`, with the run's pinned host keys. The read key is the run's `<range dir>/run/read_key`, copied into a scratch folder outside the worktree and deleted after the run.
*   The four modes run on the two planted machines, `debian-planted` and `ubuntu-planted`, as `seawall-write` with the run's write key, from the range host, with the ssh options of "Reach the machines". Port 8080 stands for the firewall step, never 22, so the run cannot cut its own access.

## Change targets

- [x] [range/scope.toml](../../../range/scope.toml) (modify): the key `address` becomes `host` in the four targets, so that the gateway reads the range's scope file. No other change. [range/README.md](../../../range/README.md) names no key of the file and needs no change for it.
- [x] [range/provision.sh](../../../range/provision.sh) and [range/README.md](../../../range/README.md) "What is planted where" (modify, spec review round 1): the range drop-in `/etc/ssh/sshd_config.d/00-seawall-range.conf` becomes `10-seawall-range.conf`, on planted and clean machines both. sshd keeps the first value it reads, and `00-seawall-range.conf` sorts before the helper's `00-seawall.conf` (`LC_ALL=C sort`), so the planted `PasswordAuthentication yes` wins over the helper's step and `apply ssh_disable_password_login` exits 1. `10-seawall-range.conf` sorts after `00-seawall.conf` and before `50-cloud-init.conf` and `60-cloudimg-settings.conf`, so the comment in `range/provision.sh` stays true. The range run checks that the clean machines still read `disabled`. `docs/threat-model.md` and `docs/m0-answers.md` name the limit: a drop-in that sorts before `00-seawall.conf` wins over the helper's.
- [x] Range run, in this order, with the results under "## Range run (2026-12-18)" in this checklist. Every command reads the host, the user and the range folder from the range settings file at run time. [⚠️ UNVERIFIED] the Linux container on the build machine reaches the tunnel's ports on the build machine's `127.0.0.1` as `host.docker.internal`. Step 3 checks it first with a TCP connect to port 2201. When it fails, the builder stops the range with `down.sh` and returns outcome "escalate" with the reason "range unreachable from the Linux container": it never binds the tunnel to another address, since a planted machine takes password logins.
    1.  Copy `range/` and `helper/` of the branch head to a new folder under `<range dir>` with `git archive` over SSH, run `range/up.sh` there and check that it exits 0 with four machines ready.
    2.  Start the tunnel of "Reach the machines" on the build machine. Copy `<range dir>/run/scope.toml` and `<range dir>/run/read_key` to a scratch folder outside the worktree.
    3.  In the container: the TCP connect check, then `cargo build --release --locked -p gateway -p cli`, then `seawall-gatewayd` as `seawall-gw` with `--socket <scratch>/gateway.sock`, `--record <scratch>/record`, `--installation`, `--scope` and `--read-key` in a scratch folder and the two groups. As the operator user, each `seawall` command with `--socket <scratch>/gateway.sock`: `seawall scope check` and `seawall --json scope check` (each target `clean`, exit 0), `seawall scope check debian-clean`, then the run edits the scope file in place, with no restart of the gateway, so that the host key of `debian-planted` is replaced by that of `debian-clean`, and `seawall scope check debian-planted` gives `refused`, which also shows that the gateway reads the scope file at each request (`refused`, `host_key_mismatch`, exit 1). Read `VmHWM` of the gateway after the checks, and the sizes of `seawall-gatewayd` and `seawall`.
    4.  As `seawall-gw`, which owns the record files (mode 0600): `seawall evidence verify --record <scratch>/record` (`record: whole`), and `seawall evidence export --record <scratch>/record <dir>` to a scratch folder. On the build machine: `scripts/verify_chain.py <dir>` exits 0 and prints the last fingerprint of the run. A copy of `<dir>` with one character of one line changed makes `scripts/verify_chain.py` exit non-zero and name that line.
    5.  On `debian-planted` and on `ubuntu-planted`, as `seawall-read`: the six facts (`ssh_password_login`, `account_state guest`, `listening 8080`, `package_version libde265-0`, `helper_checksum`, `pending`) with the planted values of [range/README.md](../../../range/README.md), `helper_checksum` equal to `sha256sum helper/seawall-helper` at the tool's commit, which is also the checksum that the gateway compares in step 3, and `pending` `none`. Then, as `seawall-write` with each fact read back as `seawall-read`:
        *   `apply ssh_disable_password_login m0ssh` (no guard): `ssh_password_login` `disabled`, `pending` `m0ssh`. `confirm m0ssh`: still `disabled`. `reverse m0ssh`: `enabled`, `pending` `none`.
        *   `apply account_lock guest m0acct 30`: `account_state guest` `locked`, `pending` `m0acct`. After 45 seconds with no `confirm`: `unlocked`, `pending` `none`.
        *   `apply firewall_restrict_port 8080 10.0.2.2/32 m0fw 30`: `listening 8080` `non-local firewall=restricted`. `confirm m0fw` within the delay. After 45 seconds: still `restricted`, `pending` `m0fw`. `reverse m0fw`: `non-local firewall=allowed`, `pending` `none`.
        *   Each `apply`, `confirm` and `reverse` exits 0. Any other exit stops the run and goes into the section with the helper's reason line.
    6.  The permission rule on the range, on both planted machines: as `seawall-read`, `apply m0x`, `confirm m0x`, `reverse m0x` and `id` exit 1 with sudo's refusal. As `seawall-write`, `inspect pending` exits 1 with sudo's refusal. As `seawall-read`, `inspect pending; id` exits 64 with the helper's refusal. The six facts read on `debian-clean` and `ubuntu-clean` give the clean values.
    7.  `range/down.sh` exits 0, the tunnel stops, and the scratch copies of the read key and the scope file are deleted. The section records the date, the image builds, the helper checksum and the tool's commit, and no host, user, folder or key.
- [x] `docs/m0-answers.md` (create): one section for each question of "Questions that M0 answers", from the three records named under "Checked on 2026-12-18" and the range run. The permission rule section quotes [helper/sudoers.d/seawall](../../../helper/sudoers.d/seawall) and the `authorized_keys` line of [helper/install.md](../../../helper/install.md) section 5, and gives the refused attempts and their results. The dependencies section points to `docs/dependencies.md` and says that `toml` and `clap` were the two rows not yet checked and which tasks checked them. A last section gives the M0 pass condition and the range run that shows it.
- [x] `docs/threat-model.md` (create): as "Decisions the design leaves open" says.
- [x] `docs/dependencies.md` (create): as "Decisions the design leaves open" says. Check the newest stable release of each crate on crates.io on the day, and run `cargo deny check` for the licenses.
- [x] [seawall.md](../../designs/seawall.md) (modify, rule 18): Q1 of "Open Questions" says that `docs/m0-answers.md` answers the questions. "Questions that M0 answers" gets one line that links `docs/m0-answers.md`, and its item "confirmation of the two not yet checked" stays as the question it was. "Threat model" gets one line that links `docs/threat-model.md`. "Dependencies" gets the check date and a link to `docs/dependencies.md`. No pass condition or behavior changes.
- [x] [README.md](../../../README.md) "Links" (modify, rule 18): one line for each of the three new documents. "State of the project" stays: M0 closes when its last task merges.
- [x] Writing audit (rule 18) of `docs/m0-answers.md`, `docs/threat-model.md`, `docs/dependencies.md`, `README.md`, `range/README.md` and the lines that the task adds to `docs/designs/seawall.md`: the better-writing, no-ai-slop and humanizer skills in full, in that order, each started by name. The findings and what changed go under "## Writing audit" in this checklist, per document and skill.
- [x] Targeted checks: `scripts/check_docs.py`, and `git grep` over the change for the values of the range settings file, which must find nothing.
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   The range run of the change targets passes every step, on both distributions, and its section records the results. It shows each part of the M0 pass condition: the four modes on Debian 13 and Ubuntu 24.04, the record written by the gateway, accepted by `scripts/verify_chain.py` and rejected after one edited line.
*   Each of the six questions has a section in `docs/m0-answers.md` with an answer and the run behind it.
*   Each row of the design's Dependencies table has a row in `docs/dependencies.md` whose version equals `Cargo.lock` and whose check date is 2026-12-18.
*   Each row of the design's "Threat model" table appears in `docs/threat-model.md` with the same meaning.
*   `scripts/check_docs.py` passes, and the full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Range run (2026-12-18)

The tool's commit: `bd2b1d2e0c29df2d84f6ce7cca15038394545ae4` (`range/` and `helper/` copied to a new folder under `<range dir>` with `git archive` over SSH). The image builds: Debian 13 genericcloud amd64 `20261209-2687` and Ubuntu 24.04 server cloudimg amd64 `release-20261213`, apt snapshot `20261216T000000Z`. The helper checksum: `d89757cd3284f882350d5b3b71e47a40e2807ac3dffeacef04167938aefe963b`, equal to `sha256sum helper/seawall-helper` at the tool's commit.

1.  `range/up.sh` exited 0 after 41 seconds with the four machines ready. Both planted consoles ended with `seawall-range: provision done`.
2.  The tunnel of "Reach the machines" ran on the build machine. The scope file and the read key of the run were copied to a scratch folder outside the worktree.
3.  The gateway ran in a `rust:1.100.1` container (`aarch64` Linux, Docker 29.10.2 on the macOS arm64 build machine), with the worktree mounted read-only and `CARGO_TARGET_DIR` outside it, as user `seawall-gw` with `--operators-group seawall-operators --approvers-group seawall-approvers`. The scope file of the run had `host = "host.docker.internal"` and the run's pinned host keys.
    *   The TCP connect to `host.docker.internal` ports 2201 to 2204 succeeded, so the `[⚠️ UNVERIFIED]` tag of the run is settled.
    *   `cargo build --release --locked -p gateway -p cli` finished.
    *   As a user in `seawall-operators`: `seawall scope check` printed `clean` for the four targets and exited 0. `seawall --json scope check` gave `"ok":true` with four targets in state `clean` and exited 0. `seawall scope check debian-clean` printed `debian-clean clean` and exited 0.
    *   The run replaced the `host_key` of `debian-planted` in the scope file with that of `debian-clean`, with the same gateway process running (no restart). `seawall scope check debian-planted` printed `debian-planted refused host_key_mismatch` and exited 1, and `--json` gave `"state":"refused","reason":"host_key_mismatch"` and exit 1.
    *   `VmHWM` of `seawall-gatewayd` after these checks: 4156 kB. Release binaries: `seawall-gatewayd` 3432856 bytes, `seawall` 1627600 bytes.
    *   The record: one file, `evidence-000001.jsonl`, 11 lines, 5785 bytes, owner `seawall-gw`, mode 0644, where the plan expected 0600. `gateway.lock` is 0600. The record folder sat in a 0700 folder of `seawall-gw`, so the operator user's `seawall evidence verify` failed with `record_io` (Permission denied).
4.  As `seawall-gw`: `seawall evidence verify --record <scratch>/record` printed `record: whole` and exited 0. `seawall evidence export` printed `exported 1 files` and exited 0, with the last fingerprint `0e0503644a467527ef41ab665333646041d3312a9e07eb479df92b2f48c5cc65`. On the build machine, `scripts/verify_chain.py` on the export printed `verify_chain: OK 0e0503644a467527ef41ab665333646041d3312a9e07eb479df92b2f48c5cc65` and exited 0. A copy with one character of the `target` value of line 5 changed (`debian-planted` to `Xebian-planted`) printed `verify_chain: FAIL <copy>/evidence-000001.jsonl:6: prev 7c728e9a... is not the fingerprint 9076c0d2... of the previous line` and exited 1: it names the line after the edited one, whose `prev` no longer matches.
5.  On `debian-planted` and `ubuntu-planted`, as `seawall-read` before the steps: `ssh_password_login` `enabled`, `account_state guest` `unlocked`, `listening 8080` `non-local firewall=allowed`, `package_version libde265-0` `1.0.15-1+deb13u2` (Debian) and `1.0.15-1build3` (Ubuntu), `helper_checksum` the checksum above, `pending` `none`. Then, on both, as `seawall-write` with each fact read back as `seawall-read`, every `apply`, `confirm` and `reverse` exited 0:
    *   `apply ssh_disable_password_login m0ssh`: `disabled`, `pending` `m0ssh`. `confirm m0ssh`: `disabled`. `reverse m0ssh`: `enabled`, `pending` `none`.
    *   `apply account_lock guest m0acct 30`: `locked`, `pending` `m0acct`. After 45 seconds with no `confirm`: `unlocked`, `pending` `none`.
    *   `apply firewall_restrict_port 8080 10.0.2.2/32 m0fw 30`: `non-local firewall=restricted`, `pending` `m0fw`. `confirm m0fw`, then after 45 seconds: `restricted`, `pending` `m0fw`. `reverse m0fw`: `non-local firewall=allowed`, `pending` `none`.
6.  The permission rule, on both planted machines: as `seawall-read`, `apply m0x`, `confirm m0x`, `reverse m0x` and `id` printed `sudo: a password is required` and exited 1. As `seawall-write`, `inspect pending` printed the same and exited 1. As `seawall-read`, `inspect pending; id` printed `seawall-helper: unknown fact` and exited 64. On `debian-clean` and `ubuntu-clean` the six facts gave `disabled`, `absent`, `not-listening`, `1.1.3-0+deb13u1` (Debian) and `1.0.15-1ubuntu0.2` (Ubuntu), the checksum above and `none`, so the clean machines still read `disabled` with `10-seawall-range.conf`.
7.  `range/down.sh` exited 0, the run's folder under `<range dir>` was removed, the tunnel stopped, and the scratch copies of the read key, the write key and the scope file were deleted.

Versions that the run read with `package_version` on the clean machines: Debian 13 `sudo` 1.9.16p2-3+deb13u5, `openssh-server` 1:10.0p1-7+deb13u4, `nftables` 1.1.3-1, `iproute2` 6.15.0-1, `systemd` 257.13-1~deb13u1, `dpkg` 1.22.22, `passwd` 1:4.17.4-2+deb13u1, `util-linux` 2.41.5-0+deb13u1, `coreutils` 9.7-3. Ubuntu 24.04 `sudo` 1.9.15p5-3ubuntu5.24.04.5, `openssh-server` 1:9.6p1-3ubuntu13.20, `nftables` 1.0.9-1ubuntu0.2, `iproute2` 6.1.0-1ubuntu6.4, `systemd` 255.4-1ubuntu8.19, `dpkg` 1.22.6ubuntu6.6, `passwd` 1:4.13+dfsg1-4ubuntu3.2, `util-linux` 2.39.3-9ubuntu6.7, `coreutils` 9.4-3ubuntu6.3. The range host: QEMU 10.1.0, edk2 OVMF 20260221, dosfstools 4.2, mtools 4.0.43.

## Writing audit

Each document went through the better-writing, no-ai-slop and humanizer skills, in that order, each started by name. The pages are concept pages (22-word sentence limit).

*   `docs/m0-answers.md`:
    *   better-writing: eleven sentences over 22 words (the ufw sentence, the drop-in paragraph, the reverse limits, the M0 figures, the range machine, the pass condition). Each was split. The drop-in paragraph became two paragraphs.
    *   no-ai-slop: one claim with no run behind it ("fits on any Linux machine that can run OpenSSH") was cut.
    *   humanizer: two staged run-ups ("The range differs from the containers in one point.", "Two limits apply.") were cut, one colon fragment ("The tool of M0:") became a sentence, and "since" became "because".
*   `docs/threat-model.md`:
    *   better-writing: ten sentences over 22 words were split, and one opening sentence about the attacker was shortened.
    *   no-ai-slop: decorative bold labels in "Limits found in M0" were removed, a duplicate sentence about mode 0644 was cut, and a passive ("can be rewritten by whoever") became active.
    *   humanizer: no further change. The bold names of the trust boundaries stay, because the reader compares the boundaries by name. The empty "cannot" cell of the helper row stays empty, as in the design.
*   `docs/dependencies.md`:
    *   better-writing: the opening sentence (34 words) was split, and a semicolon in the `nix` row became "and".
    *   no-ai-slop: no finding.
    *   humanizer: no finding.
*   `docs/m0-answers.md`, code-review fix ("three more checks" became "four more checks" in the first bullet of "The smallest machine that runs the tool"):
    *   better-writing: no finding. The bullet has 20 words, under the 22-word limit of a concept page.
    *   no-ai-slop: no finding. The colon labels a figure.
    *   humanizer: no finding.
*   `README.md` (three link lines), `range/README.md` (one table cell) and the four lines added to `docs/designs/seawall.md`: no finding in any of the three skills.

## Pre-review exclusions

*   No code change, apart from the key rename in `range/scope.toml` and the drop-in rename in `range/provision.sh` (spec review round 1). A dependency that `docs/dependencies.md` finds behind its newest release is a follow-up, not an update in this task.
*   The range tests as scripts, `.github/workflows/integration.yml` and `scripts/check-integration.sh` belong to the task that adds the first range test. The range run of this task is a manual run whose results go into this checklist.
*   `helper/tests/refused_input.sh --on-target` needs root on a target, and the range machines give no root login. It passed as root in the containers of test-2319 on both distributions. The refused-input list is part of M2's pass condition.
*   The executor, the fix flow through the gateway and the health checks are M2. The four modes run from the range host as `seawall-write`, the account that the executor will use.
*   The follow-ups of earlier tasks stay with their own records. `docs/threat-model.md` and `docs/m0-answers.md` name the limits they describe, and do not fix them.
*   Packaging (`packaging/`, `docs/install.md`) is another M0 task. The smallest machine figure covers the binaries and the gateway process, not the installed package.

## Code-review fixes

*   [nit] `docs/m0-answers.md` line 98: "three more checks" became "four more checks". This settles the [P3] entry of diff review round 1 in `followups.md`.
*   [nit] `docs/threat-model.md` line 54, record file mode: not fixed here. It stays a follow-up in `followups.md`, as the triage in `code-review.md` says.

Spec review: required

## Handoff

*   Step done: code-review fixes (one nit fixed in docs/m0-answers.md, listed under "## Code-review fixes").
*   Head: the commit "docs: code-review fixes of TEST-2325" on task/test-2325. Last reviewed head: aff9d610e80524fc4375b59f45f8d1ad698a4e80.
*   Next: fix-diff review round (rule 16) of git diff aff9d610e80524fc4375b59f45f8d1ad698a4e80.
*   Read: docs/tasks/test-2325/code-review.md, docs/tasks/test-2325/diff-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
