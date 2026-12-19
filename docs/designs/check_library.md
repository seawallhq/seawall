# Check library (second slice of Seawall)

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revision 3
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs the check library of Seawall: broad coverage of Debian 13 and Ubuntu 24.04 LTS servers, on the scale of the CIS Benchmarks and the DISA STIGs. It extends the first slice, designed in [docs/designs/seawall.md](seawall.md) ("the first-slice design" below), and keeps its parts: the helper as the trust boundary, checks built from closed lists, the approval model, the lock-out guard and the record.

The slice has four design documents:

*   This document, the core: the checks, the helper rewritten in Rust, approver-signed plans, the reversible fixes, and every decision that the other two share (the record version, the milestones, the range, the check format).
*   [check_library_advisories.md](check_library_advisories.md): installed packages against the distributions' security data.
*   [check_library_profiles.md](check_library_profiles.md): custom profiles, exceptions, the mapping to CIS and STIG identifiers, and the published coverage measure.
*   [check_library_catalogue.md](check_library_catalogue.md): every check, one row each, with its reads, expected values, profiles, fix, benchmark identifiers, range plant and milestones.

After the first slice, Seawall knows 4 checks. This slice brings it to 342 checks in 17 areas, each tied to the benchmark identifiers it covers, with a reversible fix wherever a safe reverse exists. It makes the first slice's containment claim stronger: from CL1 on, a target applies a change only when an approver's own key signed that exact change, so a compromised tool machine without an approver's key cannot change any target.

The slice builds on the first slice's M2 (fix flow). Its first milestone, the Rust port of the helper, starts after M2 meets its pass condition. Every milestone builds, passes `scripts/check.sh` and passes the `integration` job on its own, and uses nothing that a later milestone adds.

## Vocabulary

The first-slice design defines operator, approver, target, scope file, helper, check file, step type, finding, plan, fix card, saved state, lock-out guard, record, fingerprint and range. This slice adds:

*   **Check:** one entry of the library with a stable id. A check reads one or more facts, decides a state, and for class `reversible` names one fix.
*   **Area:** one of the 17 groups of checks listed in "The areas". Each area has one area file.
*   **Area file:** the TOML file of one area in `checks-library/`, such as `ssh.toml`, with one `[[check]]` entry per check.
*   **Table-keyed fact:** a fact whose argument must be a key of a closed table, such as `file_meta <path id>`.
*   **Free-argument fact:** a read-only fact whose argument has a fixed form that cannot name a secret or a file, such as `sysctl <key>`.
*   **Setting id:** one entry of a closed table that a step type applies, such as `permitrootlogin-no`. The tables are Rust constants in the shared crate `crates/protocol`, compiled into the helper. The tool names the entry and never sends the value.
*   **Property-gated step:** a step type that takes a free argument, such as an account name, and applies only when the helper itself reads, at apply time, the property that the step repairs, such as an empty password.
*   **Object of a step:** the one file, path, unit, module or mount that a step changes. At most one plan's saved state holds an object at a time.
*   **Staged step type:** a step type that `crates/protocol` declares, with its tables, before the milestone that implements it. A check can name it. Until it is implemented, the check's findings get no plan and show the check's advice, as a human-only finding does.
*   **Approver key:** an Ed25519 key pair of one approver, used only to sign plans. Its public key is enrolled on each target by a person with root there.
*   **Signed plan:** the plan block ("Approver-signed plans") with an approver's SSH signature over it.
*   **Run:** one `check` request over its targets, identified by its `corr` value. A run is complete for a target when every check of the target's profile has a line.
*   **Current state** of a target: the lines of its latest complete run.
*   **Read line:** a record line of kind `read` that holds one fact value read in a run. Check lines name the read lines they used.
*   **Watch period:** an optional time after a fix's confirm in which the gateway re-runs the step's health types and reverses the fix when one fails.
*   **Range role:** what a range machine is for. `default` is the cloud image with only the helper and its accounts installed. `clean` is hardened so that every check is clean. `planted` has one weakness for each check.
*   **Default-machine expectations:** the committed file of the expected state of every check on a `default` machine, `checks-library/expected/<distribution>.toml`.
*   **Profile, exception, mapping file, benchmark, coverage:** defined in [check_library_profiles.md](check_library_profiles.md). The built-in profiles `baseline` and `strict` are defined here, in "Profiles".
*   **Advisory data, feed, generation:** defined in [check_library_advisories.md](check_library_advisories.md), "Vocabulary".

## The Problem

The first slice answers one question: which weaknesses that automated attackers use can a person close, safely and with a record? This slice widens the question to the one a defender asks when choosing a server checker: does it check what my auditor checks? The common answer in the field is a CIS Benchmark or a DISA STIG, each with a few hundred recommendations or rules for a Linux server. Seawall's 4 checks answer that question with no, and the defender runs a second tool.

The move from attacker exposure to auditor parity is the owner's decision (2026-12-18): a defender keeps one tool only when it covers the benchmark. Exposure stays the order of work. Goal CG9 makes the checks that an attacker uses for initial access and privilege escalation come first in every milestone.

The existing tools that cover a benchmark leave three gaps:

1.  **Their fixes have no per-change reverse.** OpenSCAP can remediate (`oscap xccdf eval --remediate`) with the shell or Ansible fixes of its content, and hardening roles apply many settings at once. Neither saves the prior state of each change or reverses a change when the server stops working. A defender without a security team then avoids the fixes, because a broken production server costs more than a finding.
2.  **They run as root with content from elsewhere.** A scanner that interprets benchmark content as root on the server trusts that content. A compromised content source or tool machine runs code on every server.
3.  **Their records do not tie a reading to a change.** OVAL results and ARF reports can carry the items a scanner collected, so a reviewer can see what it read. They do not hold an append-only, chained record that ties each read to the finding, the approved fix, its health check and its reverse. The first slice's record does, and this slice keeps it.

The library must also stay true. A check that was right for one OpenSSH version can be wrong for the next, a distribution can change a default in a point release, and a benchmark renumbers its recommendations between versions.

Two more problems come with the size. First, the helper: the first slice's shell helper has 1609 lines for 7 facts and 3 step types, and this slice needs 45 facts, more than six times as many, with configuration parsing that is unsafe in root shell. The owner decided that the helper becomes a Rust binary. Second, the reach of a compromised tool machine: with 18 step types, an attacker who holds the executor can apply many more changes than in the first slice. The owner decided (2026-12-18) that every change must carry an approver's signature, checked on the target.

## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| CG1 Breadth | Seawall checks 17 areas of a Debian 13 or Ubuntu 24.04 server: `ssh`, `sudo`, `accounts`, `pam`, `sysctl`, `kmod`, `files`, `scans`, `services`, `time`, `logging`, `audit`, `cron`, `mounts`, `firewall`, `boot` and `packages`. 342 checks in the catalogue at the end of CL8, against the owner's target of about 280. | 45 facts and 18 step types in the helper (7 and 3 today). Each check is an entry in an area file. | The count is the catalogue's. CL8 records the count that ships. |
| CG2 Reversible where safe | Each check whose fix has a safe reverse gets one. Every other check is human-only, and the areas table states why. | Step types that change one object and save it. Property-gated steps. The lock-out guard on every step. An optional watch period. | A health check sees only what it tests. A failure later than the watch period is named on the fix card. |
| CG3 Containment | A compromise of the tool's machine cannot run an arbitrary command on a target, and without an approver's private key it cannot change a target at all. | A Rust helper with closed tables, gated free arguments and no-follow file changes. Approver-signed plans checked by the helper. | An approver's key signs what its holder approves. A stolen key and an approver deceived about a plan are limits ("Approver-signed plans"). |
| CG4 Defaults tracked | A change of default in a new pinned image or snapshot fails the `integration` job of the pull request that brings the new pin in. A weekly job reports a change in the newest image and notifies the maintainers. | Per-distribution expectations, default-machine expectations, the drift job. | A server can take an update that changes a default between two weekly runs. |
| CG5 One helper anyone can rebuild | The helper is one static binary per architecture, and an operator can rebuild it from the source and get the checksum that the tool pins. | Reproducible builds through `cargo run -p xtask -- helper-build`, `helper/SHA256SUMS`. | The operator trusts the pinned Rust toolchain. |
| CG6 Traceable | Each check is mapped to STIG identifiers, and to CIS identifiers once CIS agrees, and the coverage is published. | [check_library_profiles.md](check_library_profiles.md). | Seawall never claims compliance. |
| CG7 Packages | Every installed package below a fixed version of its distribution is a finding. | [check_library_advisories.md](check_library_advisories.md). | Human-only. |
| CG8 A check is data | A check that uses an existing fact and step type is an entry in an area file, a plant on the range and a line in a mapping file. Table-driven tests cover it with no new test code. | Table-driven tests over every check. | A new table entry, fact or step type is root code: it needs a spec review (AGENTS.md rule 3, as changed by this slice) and a new helper on every target. |
| CG9 Exposure first | Inside each detection and fix milestone, the checks tagged `initial-access` or `privilege-escalation` land before the others. | The `exposure` key, and the order of the tasks of each milestone. | Ordering only. No check is left out. |

The coverage targets are in [check_library_profiles.md](check_library_profiles.md), "Coverage targets". They are an owner decision: fixes are added until they are met, and a target is lowered only where a fix cannot be made safe, with the reason recorded.

**Design size:** the first slice's size holds: one operator and up to 20 targets per installation. A full run of one target on the `strict` profile reads about 250 distinct facts with their arguments, in one helper call, and writes about 250 read lines and 278 check lines.

## Non-Goals

*   No package upgrade, install or removal by the tool. Package changes land in a later slice.
*   No change that needs a reboot to take effect: kernel command line, bootloader password, audit immutable mode, partitioning. They stay human-only and land in a later slice.
*   No CIS text in the repository or in the tool's output, and no claim of compliance or certification ([check_library_profiles.md](check_library_profiles.md)).
*   No other distribution than Debian 13 and Ubuntu 24.04 LTS before CL9, which adds Ubuntu 26.04 LTS. Other distribution families land in a later slice.
*   No desktop, GUI or smart-card rules. Seawall's targets are servers.
*   No SCAP or XCCDF result files ("Future Improvements").
*   No check content from outside the repository.
*   No benchmark content, OVAL or audit script runs on a target. Only the helper runs there.

## What the library claims

A clean check means: the facts that the check read had, at this time on this target, values that the check accepts. It does not mean that the target meets the benchmark recommendation that the check maps to. Partial or stale evidence can prove a finding, never a clean state: a cut-off scan, a read past the deadline or old advisory data never gives `clean`.

## Open Questions

### Decided on 2026-12-18

The owner decided these questions. This table is the decision record that the "Rejected by owner" entries of "Alternatives Considered" in the three documents refer to, with the trade-off the owner accepted.

| Question | Decision | Trade-off accepted |
| --- | --- | --- |
| Q1 How the helper grows | A Rust binary with the same modes, arguments and exit codes as today's shell helper. One file, one checksum per architecture | Operators can no longer read the helper as one script. A build and a reproducible-build check are needed |
| Q2 Library layout | One area file per area | A diff of one check sits in a file with other checks |
| Q3 Advisory data | The distributions' own feeds. OSV.dev only if CL2 shows the same fixed versions | Two parsers instead of one |
| Q4 CIS content | Identifiers only, Seawall's own wording, never "compliant". The owner asks CIS in writing before CIS coverage is published | CIS coverage waits for CIS's answer |
| Q5 Firewall after a reboot | A boot unit that loads Seawall's firewall files. Advice only where ufw or firewalld is active | A unit file on each target |
| Q6 Narrowing on the target | An optional root-owned allow file | A second place to look when a fix is refused |
| Q7 Ubuntu 26.04 LTS | The last milestone, CL9 | Ubuntu 26.04 servers wait for the end of the slice |
| Q8 Exceptions | The finding stays a finding, with the exception attached | Readers of the record see both |
| Q9 Where the designs live | `docs/designs/` | None |
| Q10 Demand gate | Does not apply. Removed | None |
| O1 The range test's helper-checksum case | It puts a wrong value in a scratch copy of `helper/SHA256SUMS` | One case of the first slice's range test changes in CL0 |
| O5 CIS coverage before CIS answers | Only STIG coverage is published. The CIS mapping files and CIS columns are generated only after the owner records CIS's answer | Defenders who use CIS wait |
| A1 Coverage targets | Kept. Fixes are added until they are met. A target is lowered only where a fix cannot be made safe, with the reason recorded | More fix work in CL7 and CL8 |
| Batched reads | One helper call per target per run, designed now | A new argument form of `inspect` |
| Watch period | Part of this slice, in CL8 | A gateway timer and two outcome states |
| Approver-signed plans | Adopted, as CL1. Every `apply` carries an approver's signature that the helper checks | Each approver keeps a key, enrolled on every target by a person with root |
| Record version per line | `Event` carries the version of each line, so later slices write version 3 lines beside older ones | None |

### Still open

*   **O2. The fact count.** The owner's brief speaks of 8 existing facts. The helper on `main` has 7: `ssh_password_login`, `account_state`, `listening`, `package_version`, `helper_checksum`, `pending` and `os_release`. This design ports those 7.
*   **O3. Gate files.** CL0, CL1, CL2 and CL9 change `.github/workflows/integration.yml` and `scripts/check-integration.sh`, gate files of AGENTS.md rule 8. Each task's pull request body names the change under `## Gate changes`, and the owner posts the comment `Accepted by: owner <full sha>`, as rule 8 requires.
*   **O4. The outside review.** CL8's pass condition needs an outside security review of `crates/helper` and `crates/protocol` before the first release that ships the CL7 step types. The owner chooses the reviewer.

### Assumptions

Each is marked where the document relies on it. The milestone named checks it and records the result in `docs/check-library-answers.md`.

*   **A1.** `seawall-guard.service`, with `DefaultDependencies=no`, `After=local-fs.target` and `Before=sysinit.target systemd-sysctl.service systemd-modules-load.service ssh.service seawall-firewall.service`, runs before those units at boot on both distributions without an ordering cycle. CL7.
*   **A2.** A systemd drop-in with `Options=` applies to a mount unit that `systemd-fstab-generator` creates from `/etc/fstab`, and `mount -o remount` applies it at runtime. If not, `mount_option_add` does not ship and the mount-option checks stay human-only. CL2.
*   **A3.** Debian 13 mounts `/tmp` as tmpfs with `nosuid` and `nodev`. Ubuntu 24.04 keeps `/tmp` on the root file system. The default-machine expectations record what the images do. CL2.
*   **A4.** A GitHub-hosted `ubuntu-26.04` runner for a public repository has 4 vCPUs and 16 GB of memory, enough for 6 range machines of 1 GiB. CL2.
*   **A5.** OpenSSH 9.6 and 10.0 accept a `-` prefix in `Ciphers`, `MACs` and `KexAlgorithms`. CL2.
*   **A6.** `rust-lld` and the self-contained musl of the pinned toolchain link static binaries for both musl targets on Linux and macOS. If not on macOS, the `helper-build` step on macOS compiles the helper without linking and passes, and the byte comparison runs on Linux in CI (CL0 "Interfaces"), so no tool skip blocks a push. CL0.
*   **A7.** `qemu-aarch64` from the runner's packages runs the aarch64 helper tests. CL0.
*   **A8.** `cvtsudoers -f sudoers` ships with `sudo` on both distributions and expands `@includedir`. If not, the helper follows the includes itself. CL2.
*   **A9.** `ReloadPropagatedFrom=nftables.service` and `PartOf=nftables.service` on `seawall-firewall.service` load Seawall's tables again after a reload or restart of `nftables.service`. CL8.
*   **A10.** `rustix` exposes `ioprio_set`. If not, the scan runs at the normal I/O class with the lowest CPU priority, and CL4 records the I/O load it measured. CL4.
*   **A11.** `/usr/bin/getent` resolves names from directory services and `DynamicUser` units on both distributions. CL4.
*   **A12.** `sudo -n` under the forced command passes standard input to the helper, with `use_pty` set or not. CL1, and again on Ubuntu 26.04's `sudo-rs` in CL9.
*   **A13.** No CIS benchmark for Debian 13 is public yet, so the catalogue's Debian numbers are those of the CIS Debian Linux 12 Benchmark v1.1.0. The CIS task of [check_library_profiles.md](check_library_profiles.md) names the Debian benchmark it maps. CL2 checks whether a Debian 13 benchmark has appeared.
*   **A14.** M2's range test is `range/test-m2.sh`, after M1's `range/test-m1.sh`. CL0 task 1 checks the path that M2 merged and corrects the documents if it differs. CL0.
*   **A15.** The pinned apt snapshots of both distributions hold `qemu-guest-agent`, and its `guest-exec` and `guest-file-*` commands work on the range machines. CL1.

## Critical User Journeys (CUJs)

The journeys of custom profiles, exceptions, benchmarks and packages are in the two companion documents.

### CUJ 1: Check a fleet

*   **Given**: An installation with three targets, two on Debian 13 and one on Ubuntu 24.04, each with the Rust helper of this slice.
*   **When**: The operator runs `seawall check` and then `seawall report`.
*   **Then**: `check` prints the run's `corr` at once, then one line per target as each finishes, and exits as "Exit codes" says. Each target ran the checks of its profile that list its distribution, in one helper call. The record has one read line per distinct read and one `check` line for each such check and target. `report` groups the current state by area and puts the `initial-access` and `privilege-escalation` findings first. Nothing on the targets changed.

### CUJ 2: Fix a group of findings in one approval

*   **Given**: Six findings of the `ssh` area on one target, each from a reversible check. An approver whose key is enrolled on the target.
*   **When**: The operator runs `seawall fix plan --target web1 --area ssh`. The approver runs `seawall fix approve` with the six plan ids.
*   **Then**: The command line prints each fix card from the plan block it is about to sign, asks for the key's passphrase once, signs the six blocks, and sends the signatures. The gateway writes one `approval` line per plan with the key id and signature, and applies them one at a time. Each target-side `apply` checks its signature. When a plan's health check fails, the gateway reverses that plan, writes an `outcome` line with state `not_started` and reason `run_stopped` for each plan after it, and withdraws their approvals.

### CUJ 3: A compromised executor tries a change

*   **Given**: An attacker with the `seawall-exec` user and its write key on the tool's machine, and no approver's private key.
*   **When**: The attacker sends `apply sysctl_set net.ipv4.ip_forward-0 …` to a target, first with no signature, then with the signature of an old approved plan and changed arguments, then with an old plan's block and signature unchanged.
*   **Then**: The helper refuses each with exit 64 and the reasons `signature_missing`, `plan_mismatch` and `plan_replayed` (or `plan_expired`). The target is unchanged.

### CUJ 4: A distribution changes a default

*   **Given**: A maintainer moves the Ubuntu image pin of `range/machines.toml` to a newer build, in which a default changed.
*   **When**: The `integration` job runs on the pull request.
*   **Then**: The range test compares every check on `ubuntu-default` with `checks-library/expected/ubuntu-24.04.toml` and fails with the check id, the expected and the read state. The maintainer updates the file in the same pull request, so its diff shows the changed default.

### CUJ 5: A contributor adds a check

*   **Given**: A contributor wants a check for an SSH setting that an existing fact and setting id cover.
*   **When**: The contributor adds an entry to `checks-library/ssh.toml`, a plant to `range/plants.toml` and the identifiers to the mapping files, and runs `scripts/check.sh`.
*   **Then**: The table-driven tests load the entry, evaluate it on its planted and clean values, check its mapping and profile, and name what is missing. The contributor writes no test code. The `integration` job plants and checks it on both distributions.

### CUJ 6: An operator checks the helper before installing it

*   **Given**: An operator who downloads `seawall-helper-x86_64` from a Seawall release.
*   **When**: The operator follows `helper/install.md`, "Rebuild and compare": installs the pinned Rust toolchain, runs `cargo run --locked -p xtask -- helper-build` on the release's source, and compares the output's SHA-256 with `helper/SHA256SUMS`, with the release file and with what `seawall scope check` reports after the install.
*   **Then**: All four values are equal. A target whose helper differs is refused with `helper_checksum_mismatch`, as in the first slice.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Builds on | The first slice's M2. CL0 starts after M2 meets its pass condition | Owner |
| Distributions | Debian 13 and Ubuntu 24.04 LTS. Ubuntu 26.04 LTS in CL9 | First slice. Q7 |
| Helper | One static Rust binary per architecture, same modes, arguments and exit codes as the shell helper | Q1 |
| Helper dependencies | `std`, `rustix`, `sha2`, `ed25519-dalek` and `crates/protocol`. `#![forbid(unsafe_code)]` in its own code. `panic = "abort"` | Owner. `ed25519-dalek` follows from signed plans |
| Shared crate | `crates/protocol`: facts, argument rules, value forms, output limits, step types, tables, health types, parsers, Debian version order, the plan block and its signature check, exit codes. `std`, `sha2` and, from CL1, `ed25519-dalek` | Owner |
| Where configuration is parsed | In the helper, with the parsers of `crates/protocol`. Only the normalised value leaves the target | Author: the least data leaves the target, and one parser is tested on every host |
| Changes need a signature | Every `apply` carries an approver's SSH signature over the plan block. The helper verifies it against keys enrolled on the target | Owner |
| Guard on every step | Every `apply` takes a guard delay. A boot unit reverses every unconfirmed change before the services it can affect start | Review |
| File changes | No-follow opens, changes through the file descriptor, inode check at reverse | Owner |
| Reads | One helper call per target per run (`inspect batch`), with an output limit per fact | Owner |
| Scans | One file-system pass for every class, with its own deadline. A cut-off scan never gives `clean` | Owner |
| Library layout | One area file per area | Q2 |
| Profiles | `baseline` and `strict` built in from CL2. Custom profiles in CL6 | Review |
| Staged step types | Declared in `crates/protocol` with their tables from CL3. Implemented in CL7 and CL8 | Review |
| Firewall after a reboot | `seawall-firewall.service` on the target. Advice only where ufw or firewalld is active | Q5 |
| Target allow file | Optional `/etc/seawall-target/allow` | Q6 |
| Exceptions | The finding stays a finding, with the exception attached, bound to the finding's items | Q8 |
| Record | Version 2 from CL1. Each `Event` carries its own version. Readers accept every version from 1 to their own | Owner |
| Helper versions | The gateway accepts the current and the previous helper for reads. The executor accepts only the current one | Review |
| Runs | A `check` request answers at once with its `corr`. The command line follows the run through `status` | Review |
| New tools | In Rust, unless thin glue around existing shell orchestration | Owner |

### What changes from the first slice

| Part | First slice | This slice |
| --- | --- | --- |
| Helper | Shell script, 7 facts, 3 step types | Rust binary per architecture, 45 facts, 18 step types |
| Helper checksum | SHA-256 of `helper/seawall-helper`, embedded by `include_bytes!` | `helper/SHA256SUMS` (current) and `helper/SHA256SUMS.previous`, embedded by `include_str!` |
| `apply` | Words on the command line | The same words, and the signed plan block on standard input |
| Approval | The approver's group membership | Group membership and a signature with the approver's enrolled key |
| Lock-out guard | Two step types | Every step type, with a boot-time reverse of unconfirmed changes |
| Reads | One helper call per fact | One `inspect batch` call per target per run |
| Check files | One file per check, one fact | Area files, one or more reads per check, general comparisons |
| Health types | `ssh_reconnect`, `tcp_connect` | Adds `ports_unchanged`, `units_unchanged`, `fact_value`, fixed per step type, and an optional watch period |
| Plans | One plan per target at a time | One plan running per target at a time. An approval can name several plans, which wait and run in order |
| `check` request | Answers when done | Answers at once with `corr` |
| Record | Version 1 | Version 2: kinds `read`, `exception`, `data_import`, outcome states `not_started`, `watch_passed`, `watch_failed` |
| Range | Four machines, shell range tests | Six machines plus variants, `seawall-range-test` in Rust: `refused-forced` from CL0, every range case from CL2 |

### The Rust helper

**Crates.** `crates/helper` (package `helper`, binary `seawall-helper`, following the workspace's short package names) has `src/lib.rs` with every mode as a function and a thin `src/main.rs`. `crates/protocol` holds everything that the helper and the tool must agree on. The gateway, the executor, the command line and `crates/checks` depend on `crates/protocol`, so the tool and the helper have one copy of every fact, form, table, step type and of Debian version order. This replaces the first slice's tests that held four copies of the lists equal.

**Same interface.** The modes, argument words, exit codes (0, 1, 2, 64), the one stderr line, the plan id and guard delay forms, the saved-state folder `/var/lib/seawall-target/`, the lock, the transient timers `seawall-reverse-<plan id>.timer` and the `reverse-failed` marker stay as the first-slice design and [helper/install.md](../../helper/install.md) define them. This slice adds three things to that interface, and changes nothing else: `apply` reads the signed plan block from standard input (CL1), `inspect batch` reads its list from standard input (CL2), and `reverse --boot` reverses every unconfirmed saved state (CL7). The binary is installed at `/usr/local/sbin/seawall-helper`, so the `authorized_keys` lines and `helper/sudoers.d/seawall` do not change: its rules already allow `inspect *` and `reverse *`.

**Code rules.**

*   `#![forbid(unsafe_code)]` in `crates/helper` and `crates/protocol`. System calls go through `rustix` (`openat2` with `RESOLVE_NO_SYMLINKS`, `fstat`, `fchmod`, `fchown`, `flock`, `mkdirat`, `renameat`, `unlinkat`, `futimens`, `umask`, `statx`, `setpriority`, `uname`).
*   `panic = "abort"`. A panic exits with a signal status. In `inspect`, the gateway records it as `helper_failed`. In `apply`, a panic after the saved state and the reverse timer exist leaves them, so the timer reverses the step, and the executor records `no_result`, as the first slice does for a lost result.
*   External programs run with `std::process::Command`, by absolute path, with the environment cleared except `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`. No shell runs. The programs are `sshd`, `systemctl`, `systemd-run`, `nft`, `ss`, `usermod`, `chage`, `passwd`, `sysctl`, `modprobe`, `auditctl`, `augenrules`, `visudo`, `cvtsudoers`, `findmnt`, `mount`, `timedatectl`, `apt-config`, `aa-status`, `dpkg`, `dpkg-query` and `getent`. Each is a table entry of `crates/protocol` with its path.
*   `cargo deny` checks the helper's dependencies with the rest of the workspace, with the two musl targets in `deny.toml`'s `[graph] targets`. `crates/helper/tests/dependencies.rs` fails when `cargo metadata` shows a direct dependency of `helper` other than `protocol`, `rustix`, `sha2` and `ed25519-dalek`.
*   The library builds on every host, so `cargo test --workspace` runs the argument checks, the parsers and the signature checks on macOS. Off Linux, `main` prints `seawall-helper: Linux only` and exits 64, as "Interfaces" of "CL0 Rust helper" says.

**Reproducible builds** [Assumption A6]. The Rust build tool `crates/xtask` (package `xtask`, `publish = false`) has the subcommand `helper-build [--target <triple>] [--check]`. It builds `-p helper --profile helper --locked` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, with the flags set by itself in `CARGO_ENCODED_RUSTFLAGS`: `-C target-feature=+crt-static -C linker=rust-lld -C link-arg=-T<workspace>/target/xtask/no-comment-<hash>.ld --remap-path-prefix=<workspace>=/seawall --remap-path-prefix=<cargo home>=/cargo`, so the bytes do not depend on the folders. The linker script `crates/xtask/no-comment.ld` drops the `.comment` section, where `rust-lld` writes a version text that differs between macOS and Linux. The flag names a copy whose `<hash>` covers the script and the version of the metadata scheme. So cargo rebuilds after a change to either. `xtask` is also the `RUSTC_WRAPPER` of that build, around the caller's own wrapper. Cargo mixes the host triple into the `-C metadata` value of a crate through the build scripts (cargo issue 8140). So for each crate built with `--target`, the wrapper replaces that value with a hash. The hash covers the scheme version, the package name and version, the crate name, the crate types and the target. It also covers `--test`, the `--emit` values, the enabled features and the `-C` values that hold no host path. Two builds of one crate that differ in features or codegen settings never share a value. The bytes then do not depend on the build host either. It copies the outputs to `target/helper/seawall-helper-x86_64` and `target/helper/seawall-helper-aarch64`. With `--check`, it fails when either SHA-256 differs from `helper/SHA256SUMS`. The profile `helper` in the root `Cargo.toml` has `inherits = "release"`, `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` and `debug = false`. `scripts/check.sh`, `range/up.sh`, `.github/workflows/release.yml` and `helper/install.md` all use this one command.

**`helper/SHA256SUMS`** has exactly two lines in `sha256sum` form, in this order: `<64 hex>  seawall-helper-x86_64` and `<64 hex>  seawall-helper-aarch64`. A change to the helper's source updates it in the same commit. `helper/SHA256SUMS.previous` has the same form for the helper of the previous release, or no line before the first release of CL2 or later. The release that changes the helper moves the old lines into it.

**The gate.** `scope.rs` gets `expected_helper_checksums() -> &'static HelperSums` from `include_str!` of both files. The executor accepts only a current line. The gateway accepts a current or a previous line for reads, and `scope check` names the targets on the previous helper. A batch entry that the previous helper refuses with 64 because it does not know the fact gives `not_checked` with `helper_too_old`. The gate's record line has `outputs.expected`, an object `{"current": {"x86_64": <hex>, "aarch64": <hex>}, "previous": {…}}`, `outputs.helper_arch` (`x86_64`, `aarch64` or `none`) and `outputs.helper_version` (`current`, `previous` or `none`).

**Rebuild and compare.** `helper/install.md` gets a section for the operator: install rustup, which reads `rust-toolchain.toml` and its two musl targets. Run `cargo run --locked -p xtask -- helper-build --check` in the release's source tree. Compare the outputs with the release files. After the install, `seawall scope check` prints the installed checksum.

**`helper_checksum`.** The helper opens `/usr/local/sbin/seawall-helper` with no-follow, hashes the file it opened, and prints the value, as today.

### Approver-signed plans

From CL1, a target applies a change only when an approver's key signed the exact change. The first slice's approval stays: the approver's group membership on the tool's machine, the `approval` line, the executor. The signature is added on top, and the helper checks it, so a compromised gateway or executor cannot apply anything that no approver signed.

**The approver's key.**

*   **Kinds.** `ssh-ed25519`, and `sk-ssh-ed25519@openssh.com` for a FIDO hardware key. No other kind is accepted.
*   **Creation.** `seawall key create`, run as the approver, writes an Ed25519 key pair in OpenSSH form to `~/.config/seawall/approver_ed25519` (mode 0600) and `.pub`, encrypted with a passphrase that it requires. A hardware key is created with `ssh-keygen -t ed25519-sk`. `seawall key show [--key <file>]` prints the enrollment line `<key id> <key type> <base64 public key> <user>`. The key id matches `^[a-z0-9][a-z0-9-]{0,31}$` and is chosen by the approver.
*   **Enrollment on a target.** A person with root on the target adds the line to `/etc/seawall-target/approvers` (owner root, mode 0644, a regular file), as `helper/install.md` describes. Seawall never writes this file, so a compromised tool cannot enroll a key of its own. The file holds at most 64 lines of `<key id> <key type> <base64 public key> [comment]`, and lines starting with `#`. A file that is missing, not owned by root, writable by group or others, a link, or with a line of another form is invalid: every `apply` is refused with `approvers_file_invalid`, and `confirm` and `reverse` still work.
*   **Enrollment on the tool's machine.** `/etc/seawall/approvers` (root, 0644) holds `<key id> <user> <key type> <base64 public key>` per approver. The gateway reads it to check, before any target call, that a signature verifies and that the key belongs to the calling user. `/etc/seawall/approvers-revoked` holds the SHA-256 fingerprints of revoked keys.
*   **The fact `approver_keys`** prints `<key id> <SHA256 fingerprint>` per enrolled key, `none`, or `invalid <reason>`. `seawall scope check` reads it and lists, per target, the approvers whose key is missing and every revoked key that is still enrolled.
*   **Rotation.** Enroll the new key on every target and on the tool's machine, sign with it, then remove the old lines. Both keys work in between.
*   **Revocation.** Add the fingerprint to `/etc/seawall/approvers-revoked`, which makes the gateway refuse it at once with `key_revoked`, and remove the line from every target, which `scope check` then confirms. A plan signed with the key before the revocation can still reach a target until its `not-after` time if an attacker holds the executor, at most `plan_expiry_seconds` (up to 7 days). The fix card says so, and `helper/install.md` tells the operator to remove the line on the targets first when a key is lost.

**The plan block.** The gateway builds it at `fix_plan` and stores it with the plan. It is ASCII, nine lines, each ending in a line feed, with no other bytes:

```text
seawall-plan 1
target <target name>
host-key <SHA256 fingerprint of the target's pinned host key, as ssh-keygen -l prints it>
plan <plan id>
step <step type>
args <the argument words of apply, separated by one space, or ->
guard <guard delay in seconds, or - for a step that has no guard delay>
not-after <UTC time, YYYY-MM-DDTHH:MM:SSZ>
nonce <32 lowercase hex digits from the gateway's random source>
```

`guard` is `-` for a step that `apply` runs without a guard delay, until every step is guarded from CL7. `not-after` is the plan's expiry, `plan_expiry_seconds` after the plan was made. `crates/protocol/src/plan_block.rs` writes and parses the block, so the gateway, the command line and the helper share one form.

**Signing.** The signature is an OpenSSH signature (`SSHSIG`, the form of `ssh-keygen -Y sign`) with the namespace `seawall-plan` and hash `sha512`, over the block's bytes.

*   **On the tool's machine.** `seawall fix approve <plan>...` asks the gateway for each block (`plan_show`), prints each fix card from the block itself (step type, setting id and the table's description and worst effect from `crates/protocol`), asks once for the key's passphrase, signs each block with the `ssh-key` crate, and sends `fix_approve`. `--key <file>` chooses the key. `--signer ssh-keygen` runs `/usr/bin/ssh-keygen -Y sign -n seawall-plan -f <key>` on each block instead, for a hardware key.
*   **Off the tool's machine.** `seawall fix export <plan>... --out <folder>` writes each block as `<plan id>.plan`. The approver copies the folder to their own machine, checks each block, runs `ssh-keygen -Y sign -n seawall-plan -f <key> <plan id>.plan` on each, copies the `.sig` files back, and runs `seawall fix approve --signatures <folder>`. This keeps the key off the tool's machine.

**The gateway.** `fix_approve` takes `{"plan": <id>, "key_id": <id>, "signature": <armored SSHSIG>}` (CL1), and a list of these in `plans` (CL7). The first slice's form without a signature is refused with `signature_missing`. The gateway refuses, as a `refusal` line and before any target call: `signature_missing`, `key_unknown` (not in `/etc/seawall/approvers`), `key_not_yours` (the key belongs to another user), `key_revoked`, `signature_invalid`. The `approval` line's `outputs` hold `key_id`, `key_fingerprint`, `block_sha256` and `signature`. The executor's `apply` request gains `block` and `signature`, which the executor writes to the helper's standard input.

**The helper.** `apply` reads at most 8 KiB from standard input [Assumption A12]: the block, a line `signature <key id>`, and the armored signature. After the first slice's argument checks, and before any other check or change, it refuses with exit 64, the target unchanged, and one stderr line `seawall-helper: refused: <reason>`:

| Reason | When |
| --- | --- |
| `signature_missing` | Standard input is empty or has no `signature` line |
| `plan_malformed` | The block is not exactly the form above |
| `plan_mismatch` | The block's plan id, step, arguments or guard differ from the command line |
| `host_key_mismatch` | The block's `host-key` is the fingerprint of none of the target's `/etc/ssh/ssh_host_*_key.pub` files |
| `approvers_file_invalid` | As above |
| `key_unknown` | The key id is not in the approvers file, or the signature's public key differs from the enrolled one |
| `signature_invalid` | The namespace, the hash or the Ed25519 signature is wrong, or a hardware-key signature lacks the user-presence flag |
| `plan_expired` | The target's clock is past `not-after`, or `not-after` is more than 7 days and 5 minutes ahead |
| `plan_replayed` | `/var/lib/seawall-target/signed/<nonce>` exists |

The helper verifies with `ed25519-dalek` (BSD-3-Clause, `verify_strict`) and `sha2`, and parses `SSHSIG` and the OpenSSH public key form in `crates/protocol`. For a hardware key, the signed message is the SHA-256 of the key's application string, the flags byte, the counter and the SHA-256 of the `SSHSIG` data, as OpenSSH defines it. After every check passes, the helper creates `/var/lib/seawall-target/signed/<nonce>` with `O_EXCL` under the lock, holding `not-after`, and removes the files whose `not-after` passed more than a day ago. The saved state records the nonce, the key id and the block's SHA-256.

**Confirm and reverse** need no signature. `confirm` and `reverse` act only on a saved state that a signed `apply` created, so their worst effect is to keep a change that an approver signed, or to undo it, which reopens a finding. The first slice's threat model already gives the executor that power through the guard.

**What it protects against.** A compromised gateway, executor, service user, write key or record can no longer change a target: they cannot apply an unsigned plan, change the arguments of a signed one, use it on another target, use it after its expiry, or use it twice. When approvers sign off the tool's machine or with a hardware key that needs a touch, this holds against root on the tool's machine too. Each change in the record names the key that signed it.

**What it does not protect against.** A stolen approver key with its passphrase, or a hardware key in an attacker's hands. Root on the tool's machine when the approver signs there with a key file: root can read the file and the passphrase. An approver who signs a plan without reading its card. A wrong step in a merged check file: the approver signs the step that the check names. Denial of service: an attacker with the executor can still undo or hold back signed changes, and the gateway can still lie about facts. A careless enrollment by a person with root on the target. A wrong clock on the target, which moves the expiry. The `time` area checks the clock's sync.

**Changes to the first slice's contract.** `fix_approve` needs a signature. The executor's `apply` request carries `block` and `signature`. The helper's `apply` reads them from standard input and refuses without them. `helper/install.md` adds the approvers file to the install. The first-slice design, `docs/agents.md`, `docs/threat-model.md` and `helper/install.md` change in CL1.

### Rules of the helper

1.  **The helper reads, parses and normalises. The tool judges.** A fact prints the target's value in the fixed form that `crates/protocol` defines. The helper parses configuration in Rust with the parsers of `crates/protocol`, and uses a system's own tool where one gives the effective value: `sshd -T`, `systemctl show`, `findmnt`, `auditctl -l`, `apt-config dump`, `sysctl -n`, `cvtsudoers`. Only the value a check needs leaves the target, never a whole file.
2.  **Every argument is one of five kinds.** A key of a closed table. A free argument of a read-only fact, with a form that cannot name a secret: `sshd_option`, `sysctl`, `sysctl_persisted`, `unit`, `kmod`, `limits`, and the excluded paths of `scan`, which only narrow what the walk reads. A free argument of a property-gated step: `account_lock_empty`, `account_nologin`, `logfile_restrict`. A bounded port list of a firewall step, with the first slice's rules. A plan id or guard delay. Nothing else is accepted.
3.  **No fact prints a secret, and no fact takes a free key into a file that can hold one.** A password hash, a key or a credential never leaves the target. `accounts` prints whether a password field is empty, locked or set. `grub_password` prints `set` or `unset`. `config_value` and `apt_setting` read only the keys their tables list, and no listed key holds a secret. `sudo_rules` prints command paths without arguments. `kernel_cmdline` reads only the parameters of its table. URLs that a fact prints, such as the sources of [check_library_advisories.md](check_library_advisories.md), have their user and password part blanked (`http://<blanked>@proxy`). Fixture tests hold secrets in every parsed file and check that none is printed.
4.  **Files are changed through a no-follow descriptor.** A step opens its object with `openat2` and `RESOLVE_NO_SYMLINKS`, refuses anything but the expected file type, changes mode and owner with `fchmod` and `fchown` on that descriptor, and writes a new file with `O_CREAT | O_EXCL` into a folder it opened the same way, then renames it. The saved state records the device and inode. A reverse opens the same way and exits 2, leaving the `reverse-failed` marker, when the device or inode differs.
5.  **One saved state per object.** `apply` exits 1 with `busy` when another plan's saved state holds the same object. The object of a line edit is the whole file, so a second key of the same file waits until the first plan is reversed or confirmed and its saved state is gone. Reverses never meet stale state, whatever their order.
6.  **Every `apply` is signed and guarded.** It needs a valid signed plan block ("Approver-signed plans") from CL1, and from CL7 a guard delay for every step type ("The lock-out guard on every step").
7.  **The target can narrow.** When `/etc/seawall-target/allow` exists, `apply` refuses with exit 64 and `not_allowed_here` any step that the file does not allow. The file is owned by root, mode 0644 or narrower, a regular file. Each line is `step <step type>`, which allows every use of the step type, or `setting <step type> <table key>`, which allows one entry. Blank lines and lines starting with `#` are ignored. A gated step with a free argument is matched by its step type only. Any other line makes the file invalid, and `apply` then refuses every step with `allow_file_invalid`. `confirm` and `reverse` are never narrowed. Example:

    ```text
    # This web server takes kernel and SSH settings only.
    step sysctl_set
    setting sshd_set permitrootlogin-no
    setting sshd_set x11forwarding-no
    ```

### Batched reads

`seawall-helper inspect batch` reads from standard input [Assumption A12] at most 512 lines and 64 KiB, each `<fact> [<argument words>]`. It checks every line with the rules of a single `inspect`, and refuses the whole batch with exit 64 when one line is refused, before it reads anything. It then reads the facts in the given order and prints, for each, a header line `#seawall <index> <status> <length>` followed by `<length>` bytes and a line feed. The status is the single call's exit code (`0`, `1` or `64`), or `skipped` for an entry not started before the batch's deadline of 280 seconds. The bytes are the fact's output, or its one stderr line when the status is not 0. The batch exits 0 when it printed every header.

The gateway sends one batch per target and run: `helper_checksum` first, then every read of the run, fast facts before `scan`. It checks the checksum line before it uses any other value, and treats a mismatch as the first slice's gate refusal. The plan-time and health-check reads of the fix flow are batches of their own. One batch is one `sudo` session, so a run writes one `sudo` entry per target to the target's authentication log instead of about 250.

**Output limits.** Each fact has `Fact::max_output()` in `crates/protocol`: 4 MiB for `scan` and `package_versions`, 256 KiB for `accounts`, `groups`, `active_units`, `listening_ports`, `pam_stack` and `glob_meta`, and 64 KiB for every other fact. The helper cuts an entry at its limit and marks it `incomplete output_limit`. `crates/gateway/src/read.rs` replaces the first slice's fixed 64 KiB limit and one-line rule with the batch's sum of limits, at most 24 MiB, accepts the multi-line forms of `crates/protocol`, and uses a channel timeout of 300 seconds for a batch with `scan` and 60 seconds for one without.

### Facts

The first slice's 7 facts stay with their forms. The new facts of this document are below. The facts `package_versions` and `apt_sources` are in [check_library_advisories.md](check_library_advisories.md). "Free" names the form of a free argument. "Table" names a table of `crates/protocol`.

| Fact | Argument | Prints |
| --- | --- | --- |
| `sshd_option` | Free: `^[a-z][a-z0-9]{1,40}$` | The keyword's value in `sshd -T`, or `unset` |
| `sshd_match_keywords` | None | The keywords that a `Match` block of `sshd_config` or its `Include` files sets, one per line, sorted, or `none` |
| `sysctl` | Free: `^[a-z0-9_]+(\.[a-z0-9_-]+){1,6}$` | The running value, blanks collapsed, or `absent` |
| `sysctl_persisted` | Same | The value that `systemd-sysctl` sets at boot, from `/etc/sysctl.conf` and the `sysctl.d` folders in its order with globs, or `unset` |
| `config_value` | Table `config_keys`: a file id and one of that file's keys, two argument words | The effective value of the key in that file and its drop-ins, or `unset` |
| `pam_stack` | Table `pam_services` | The effective stack after `@include` and `include` and `substack` are expanded: one rule per line, `<type> <control> <module> <arguments>` |
| `sudo_defaults` | None | The effective `Defaults` settings, one `<name> <value>` per line, sorted, with `-` as the value of a flag |
| `sudo_rules` | None | One line per rule outside `/etc/sudoers.d/seawall`: file, user list, run-as, tags, and the command paths without their arguments |
| `accounts` | None | One line per account: 1 name, 2 UID, 3 GID, 4 shell, 5 `empty`, `locked`, `set` or `in-passwd`, 6 to 10 the aging fields minimum, maximum, warning, inactive, expiry, 11 `last_change_future`, 12 `gid_known`, 13 `home` (`absent` or `<mode> <owner>`), 14 `system` (UID below `UID_MIN`). Never a hash |
| `groups` | None | One line per group: name, GID, members |
| `shells` | None | The lines of `/etc/shells`, comments left out |
| `root_path` | None | One line per folder of `ENV_SUPATH` in `/etc/login.defs` and of `PATH` in `/etc/environment`: the folder, then `absent` or the `file_meta` form |
| `shell_settings` | None | `umask_system <value>`, `umask_root <value>` and `tmout <value> <readonly or not-readonly>`, each `unset` when no file sets it, from a static read of the login shell's files in the order a login shell reads them. Nothing is run |
| `file_meta` | Table `paths` | `absent`, or `<type> <mode> <owner> <group>`, mode in four octal digits, from `lstat` |
| `glob_meta` | Table `globs` | The same for each match of a fixed pattern, one line per file with its path |
| `scan` | 0 to 16 excluded paths, each `^/[A-Za-z0-9._/-]{1,200}$` without `..` | Per class: the lines, the count and the SHA-256, then `complete` or `incomplete <reason>` ("The scan") |
| `mount` | Table `mounts` | `not-separate`, or `<fstype> <options>` of the mount at that exact point |
| `mount_persisted` | Table `mounts` | The options of the next boot, from `findmnt --fstab` and the mount unit with its drop-ins (`systemctl show`), or `none` |
| `unit` | Free: `^[A-Za-z0-9@._:-]{1,128}\.(service\|socket\|timer\|mount\|path)$` | `not-found`, or `<unit file state> <active state>` |
| `active_units` | None | One line per loaded service unit that is active, activating or failed: name, service type, active state, sub-state, `NRestarts`, sorted |
| `listening_ports` | None | One line per listening TCP or UDP socket: protocol, port, `local` or `non-local`, the owning unit or `-`, and `ruled` (`yes` when an accept rule of the running ruleset names the port) |
| `firewall_input` | None | `<manager> <policy> <loopback_guard> <ssh_limit>`: manager `none`, `ufw`, `firewalld`, `nftables` or `mixed`. Policy `drop` when every address family has an input base chain with policy drop, else `accept`, and `accept` when unsure. `loopback_guard` `yes` when loopback addresses from other interfaces are dropped. `ssh_limit` `yes` when ufw rate-limits port 22 |
| `seawall_tables` | None | One line per Seawall firewall file in `/etc/seawall-target/nftables/`: its table name and `loaded` or `missing` in the running ruleset, or `none` |
| `kmod` | Free: `^[a-z0-9_-]{1,56}$` | `<loaded or not-loaded> <loadable, disabled or absent>` |
| `audit_status` | None | `not-installed`, or `<enabled flag> <failure flag> <backlog limit>` |
| `audit_ruleset` | Table `audit_rulesets` | `complete` or `missing <n>`: the loaded rules from `auditctl -l`, normalised and with keys left out, against the table's rules for the running architectures |
| `audit_ruleset_persisted` | Table `audit_rulesets` | The same against the rules that `augenrules` loads at boot |
| `time_sync` | None | `ntp=<yes or no> synced=<yes or no> local_rtc=<yes or no>` |
| `kernel_release` | None | The running kernel release, from the `uname` system call |
| `apparmor` | None | `disabled`, or `enabled <profiles in enforce> <in complain> <unconfined processes with a profile>` |
| `kernel_cmdline` | Table `cmdline_params` | The parameter's value in `/proc/cmdline`, `present` without a value, or `absent` |
| `grub_password` | None | `set` or `unset` |
| `banner` | Table `banners`: `issue`, `issue_net`, `motd` | `absent`, `os-info` or `no-os-info` |
| `limits` | Free: `^[a-z]{2,16}$` | The hard limit of the item for `*` from `limits.conf` and `limits.d`, or `unset` |
| `apt_setting` | Table `apt_keys` | The value from `apt-config dump`, blanked when it carries a user, or `unset` |
| `approver_keys` | None | `<key id> <SHA256 fingerprint>` per key of `/etc/seawall-target/approvers`, `none`, or `invalid <reason>` ("Approver-signed plans") |

That is 36 new facts here and 2 in the advisories document: 45 with the first slice's 7. [check_library_catalogue.md](check_library_catalogue.md) names the facts that each check reads.

`config_files` holds, for each file id, the main path, the drop-in folder if any, the parser (`space` for `KEY value`, `equals` for `key = value`, `systemd` for a section file whose drop-ins override in file-name order, read like `systemd-analyze cat-config`) and the section. The file ids: `login_defs`, `useradd_defaults`, `pwquality`, `faillock`, `journald`, `coredump`, `timesyncd`, `chrony`, `auditd`, `rsyslog`, `grub_defaults`, `limits`, `ssh_client` (first value wins, as `ssh` reads it), `aide` and `journal_upload`. For `rsyslog`, the readable keys are `$FileCreateMode` and the presence of `imtcp`, `imudp` and `omfwd`, printed as `input_imtcp`, `input_imudp` and `action_omfwd` with the value `present`, never their arguments. `config_keys` lists the readable keys of each file. A key that can hold a secret, such as an `rsyslog` action password, is never in it.

**Sources, parsers and milestones.** Each new fact has a parser module in `crates/protocol/src/parse/` with fixtures in `crates/protocol/tests/fixtures/<module>/`, taken from both range images and with secrets added:

| Facts | Source on the target | Module | From |
| --- | --- | --- | --- |
| `approver_keys` | `/etc/seawall-target/approvers` | `approvers` | CL1 |
| `sshd_option`, `sshd_match_keywords` | `sshd -T`, `sshd_config` and its `Include` files | `sshd` | CL3 |
| `sysctl`, `sysctl_persisted` | `/proc/sys`, `/etc/sysctl.conf`, `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/lib/sysctl.d` | `sysctl_d` | CL3 |
| `config_value`, `limits` | The files of `config_files` | `config`, `limits` | CL3 |
| `pam_stack` | `/etc/pam.d` | `pam` | CL3 |
| `sudo_defaults`, `sudo_rules` | `cvtsudoers -f sudoers` [Assumption A8] | `sudoers` | CL3 |
| `accounts`, `groups` | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/login.defs` | `passwd_shadow` | CL3 |
| `shells`, `root_path`, `shell_settings` | `/etc/shells`, `/etc/login.defs`, `/etc/environment`, the login shell's files | `shell_settings` | CL3 |
| `file_meta`, `glob_meta` | `lstat` | none | CL3 |
| `mount`, `mount_persisted` | `findmnt`, `findmnt --fstab`, `systemctl show` of the mount unit | `findmnt`, `systemd_show` | CL3 |
| `unit`, `active_units` | `systemctl show` | `systemd_show` | CL3 |
| `listening_ports` | `ss -Hlntup` | `ss` | CL3 |
| `firewall_input`, `seawall_tables` | `nft -j list ruleset`, `/etc/seawall-target/nftables/` | `nft` | CL3 |
| `kmod` | `/proc/modules`, `modprobe -n -v`, `/etc/modprobe.d` | `modprobe_d` | CL3 |
| `audit_status`, `audit_ruleset`, `audit_ruleset_persisted` | `auditctl -s`, `auditctl -l`, `/etc/audit/rules.d` | `audit_rules` | CL3 |
| `time_sync` | `timedatectl show` | `timedatectl` | CL3 |
| `kernel_release` | `uname` | none | CL3 |
| `apparmor` | `aa-status --json` | `apparmor` | CL3 |
| `kernel_cmdline` | `/proc/cmdline` | `cmdline` | CL3 |
| `grub_password` | `/boot/grub/grub.cfg` | `grub` | CL3 |
| `banner` | `/etc/issue`, `/etc/issue.net`, `/etc/motd` | `banner` | CL3 |
| `apt_setting` | `apt-config dump` | `apt_config` | CL3 |
| `scan` | The walk, `/var/lib/dpkg/info/*.list`, `dpkg --verify`, `getent` | `dpkg_info` | CL4 |

The first slice's 7 facts keep their logic, ported in CL0 to the modules `os_release`, `sshd`, `passwd_shadow`, `dpkg_status`, `ss` and `nft`.

### The scan

The fact `scan` walks the local file systems once and collects every class on the way:

*   `setuid <mode> <owner> <group> <package or none> <verified, modified or unknown> <path>`: a file with the setuid or setgid bit. The package comes from `/var/lib/dpkg/info/*.list`. The helper runs `dpkg --verify <package>` once for each owning package, at most 64, and marks the file `modified` when `dpkg` lists it.
*   `world_writable <mode> <owner> <group> <path>`: a regular file writable by others.
*   `sticky_missing <mode> <owner> <group> <path>`: a folder writable by others without the sticky bit.
*   `unowned <uid> <gid> <path>` and `unresolved <uid> <gid> <path>`: a file whose owner or group is not in `/etc/passwd` or `/etc/group`. The static helper has no name service, so it asks `/usr/bin/getent passwd <uid>` and `getent group <gid>` once for each such id, at most 256 ids [Assumption A11]. An id that `getent` finds is not printed. An id that `getent` reports as unknown is `unowned`. An id that `getent` did not answer is `unresolved`, and the `unowned` check is `check_failed` with `owner_lookup_failed` when only `unresolved` lines remain.
*   `log_file <mode> <owner> <group> <path>`: a regular file under `/var/log/` whose mode is wider than 0640, except `wtmp`, `btmp` and `lastlog`, whose modes the login tools need.

**Order and limits.** The local file systems are the mounts whose type is `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `f2fs`, `zfs`, `tmpfs` or `vfat`. The walk starts with the root file system, then the others in `findmnt` order, opens each folder with no-follow, stays on the mount it started on, and skips the paths of its arguments. It lowers its CPU priority to the lowest with `setpriority` and its I/O class to idle with `ioprio_set` [Assumption A10]. A path with a byte outside printable ASCII is printed as `<unprintable>`. For each class, the helper prints its first 2000 lines, then `count <class> <n>` and `sha256 <class> <hex>` over every line of the class. The last line is `complete`, or `incomplete deadline` after 240 seconds, or `incomplete output_limit`.

**Excluded paths.** The scope file gets `scan_exclude` per target, a list of 0 to 16 absolute paths, such as a large data volume. The gateway passes it as the `scan` argument, and the read line records it.

**States.** A check that reads `scan` is a `finding` when its class has a line, whether the scan was complete or not. It is `clean` only when the scan is `complete` and the class is empty. A class that is empty in an incomplete scan gives `not_checked` with `scan_incomplete`. CL4's pass condition requires `complete` on a machine with 200000 planted files.

### Step types

Each new step type follows the first slice's `apply` order, with the signature first: check the input, check the signed plan, refuse a plan id with a saved state or a loaded timer, check the allow file and the precondition, refuse a busy object, save the prior state, schedule the reverse, perform the step through a no-follow descriptor, check that it took effect, and restore when it did not. A file that a step writes has `seawall` and the setting id in its name, so an operator can tell it apart and `seawall uninstall` can list it. Every step type is guarded from CL7 ("The lock-out guard on every step").

| Step type | Argument | What it does | Saved prior state | Reverse | From |
| --- | --- | --- | --- | --- | --- |
| `sshd_set` | Table `sshd_settings` | Writes `/etc/ssh/sshd_config.d/00-seawall-<keyword>.conf` with one line, runs `sshd -t`, checks `sshd_option`, reloads `ssh` as the first slice does | The file's bytes, device and inode, when it existed | Puts the bytes back or removes the file, `sshd -t`, reload | CL7 |
| `sysctl_set` | Table `sysctl_settings` | Writes `/etc/sysctl.d/zz-seawall-<key>.conf`, sets the running value, checks `sysctl` and `sysctl_persisted` | The running value, and the file when it existed | Restores the file and the running value | CL7 |
| `config_set` | Table `config_settings` | Drop-in files (`pwquality`, `journald`, `coredump`, `timesyncd`, `limits`): writes `<folder>/zz-seawall-<setting id>.conf`. Files without a drop-in folder (`login_defs`, `useradd_defaults`, `faillock`, `auditd`): replaces the key's active lines with one line in place of the first, or appends it. Then the table's after-action: `systemctl restart systemd-journald.service`, `systemctl restart systemd-timesyncd.service`, for `auditd` the reload signal that CL2 settles, because `auditd.service` refuses a manual stop, or nothing | Drop-in: the file when it existed. Line: the whole file's bytes, device and inode | Drop-in: restore or remove. Line: when the file's bytes are those the step wrote, puts the saved bytes back, otherwise exit 2 | CL7 |
| `sudo_default_set` | Table `sudo_settings` | Writes `/etc/sudoers.d/zz_seawall_<setting>` (0440) with one `Defaults` line, `visudo -cf` on it, then `visudo -c` | The file when it existed | Restores or removes, `visudo -c` | CL7 |
| `file_restrict` | Table `paths` | Clears the mode bits outside the entry's maximum mode and sets the entry's owner and group | Mode, owner, group, device, inode | Restores them when device and inode match | CL7 |
| `glob_restrict` | Table `globs` | The same for each match | The same for each file | The same for each file that still matches | CL7 |
| `kmod_disable` | Table `modules` | Writes `/etc/modprobe.d/zz-seawall-<module>.conf` with `install <module> /bin/false` and `blacklist <module>`, and unloads the module when it is loaded and unused. Refused (exit 1) when it is in use | The file when it existed, and whether the module was loaded | Restores or removes the file, then loads the module when it was loaded | CL7 |
| `service_disable` | Table `units_disable` | `systemctl disable --now` and `systemctl mask` of the entry's units | Each unit's unit file state and active state | `unmask`, then `enable` and `start` as they were | CL8 |
| `service_enable` | Table `units_enable` | `systemctl enable --now`. Refused when a unit that the entry names as conflicting is active | Unit file state and active state | `disable` and `stop` as they were | CL8 |
| `audit_rules_add` | Table `audit_rulesets` | Writes `/etc/audit/rules.d/zz-seawall-<ruleset>.rules`, runs `augenrules --load`, checks `audit_ruleset`. Refused when `auditd` is not active, when the loaded rules are immutable (`-e 2`), or when the loaded rules differ from the rules that `augenrules` loads from `rules.d`, because `augenrules --load` replaces the whole loaded set | The file when it existed | Removes or restores it, `augenrules --load` | CL8 |
| `account_lock` | The first slice's account list | Unchanged | Unchanged | Unchanged | First slice |
| `account_lock_empty` | Free account name, gated | `passwd -l`. Only for an account whose password field the helper reads as empty, never `root` or a Seawall account | The empty state | `passwd -d` | CL8 |
| `account_nologin` | Free account name, gated | `usermod -s /usr/sbin/nologin`. Only for an account with a UID below `UID_MIN`, not `root`, `sync`, `shutdown`, `halt` or a Seawall account, whose shell is not `nologin` or `false`. Its checks are `strict` only | The prior shell | `usermod -s` of the prior shell | CL8 |
| `logfile_restrict` | Free path, gated | Clears group write and every bit for others. Only for a regular file of the form `^/var/log/[A-Za-z0-9._/-]{1,200}$` without `..`, not `wtmp`, `btmp` or `lastlog`, opened with no-follow at every folder, with one hard link (`st_nlink` is 1) | Mode, device, inode | Restores the mode when device and inode match | CL8 |
| `firewall_default_drop` | 0 to 64 TCP ports and 0 to 64 UDP ports, each list comma-separated or `-` | Adds the nftables table `inet seawall-default`: an input chain of policy drop that accepts loopback, `established` and `related`, ICMP and ICMPv6 neighbour discovery and errors, DHCPv4 client replies (UDP from port 67 to port 68), DHCPv6 client replies from `fe80::/10` (UDP 547 to 546), and the listed ports, and drops loopback addresses from other interfaces. Refused when ufw or firewalld is active, when the table exists, or when a port that `sshd -T` listens on is missing from the TCP list. Writes the table to `/etc/seawall-target/nftables/seawall-default.nft` too | None to keep: the table and the file did not exist | Deletes the table and the file | CL8 |
| `firewall_restrict_port` | The first slice's | As in the first slice, and from CL8 also writes its table to `/etc/seawall-target/nftables/` | Also the file | Also removes the file | First slice, file in CL8 |
| `mount_option_add` | Table `mounts`, then `nodev`, `nosuid` or `noexec` | Writes a drop-in for the mount unit with the next-boot options plus the new one, `systemctl daemon-reload`, `mount -o remount,<option>`. Ships only if CL2 confirms A2 | Whether the drop-in existed, the running options | Removes the drop-in, `daemon-reload`, `mount -o remount` with the opposite option (`dev`, `suid` or `exec`) when the running options did not have the new one | CL8 |
| `ssh_disable_password_login` | None | Unchanged | Unchanged | Unchanged | First slice |

**Staging.** `crates/protocol` declares every step type and its tables in CL3, with `IMPLEMENTED_STEPS` listing those that the helper performs. Until a step type is in that list, the helper refuses it with exit 64, and `Check::plan` returns no plan for its checks: `fix_plan` lists their findings under `advice` with the reason `fix_not_yet_available`. CL7 and CL8 add each step type to the list in the same task that implements it.

**Tables.** Each table entry carries its value and its worst effect as a doc comment, which "Threat model" and the fix card draw on. The Fix column of [check_library_catalogue.md](check_library_catalogue.md) names every entry, and `crates/protocol/tests/tables_tests.rs` keeps the two equal. Examples:

*   `sshd_settings`: `permitrootlogin-no`, `permitemptypasswords-no`, `hostbasedauthentication-no`, `ignorerhosts-yes`, `permituserenvironment-no`, `x11forwarding-no`, `allowtcpforwarding-no`, `maxauthtries-4`, `maxsessions-10`, `maxstartups-10-30-60`, `logingracetime-60`, `clientaliveinterval-300`, `clientalivecountmax-1`, `x11uselocalhost-yes`, `loglevel-verbose`, `usepam-yes`, `gssapiauthentication-no`, `banner-issue-net`, and `ciphers-no-weak`, `macs-no-weak` and `kexalgorithms-no-weak`, which remove weak algorithms with the `-` prefix [Assumption A5].
*   `sysctl_settings`: the IPv4 and IPv6 redirect, source-route, forwarding, martian-logging, reverse-path, SYN-cookie, broadcast-ICMP and router-advertisement keys, and `kernel.randomize_va_space`, `kernel.yama.ptrace_scope`, `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden`, `fs.suid_dumpable`, `fs.protected_hardlinks`, `fs.protected_symlinks`, `fs.protected_fifos`, `fs.protected_regular`.
*   `units_disable`: `avahi-daemon`, `cups`, `isc-dhcp-server`, `slapd`, `nfs-server`, `rpcbind`, `named`, `vsftpd`, `dovecot`, `smbd`, `squid`, `snmpd`, `ypserv`, `rsync`, `xinetd`, `inetutils-inetd`, `tftpd-hpa`, `autofs`, `bluetooth`, `apache2`, `nginx`, `chrony` and `systemd-timesyncd` (for a second time daemon). `ssh`, `systemd-*` except `systemd-timesyncd`, `cron` and `seawall-*` are never entries.
*   `modules`: `cramfs`, `freevxfs`, `hfs`, `hfsplus`, `jffs2`, `udf`, `usb-storage`, `dccp`, `sctp`, `rds`, `tipc`, `squashfs`. `squashfs` and `udf` are `strict` only, and `kmod_disable` refuses `squashfs` while `snapd.service` is active, because snaps mount it.
*   `audit_rulesets`: `time-change`, `identity`, `system-locale`, `mac-policy`, `logins`, `session`, `perm-mod`, `access`, `mounts`, `delete`, `sudoers`, `sudo-log`, `modules`. A ruleset for privileged commands depends on each target's setuid files, so it is not a table entry, and its check is human-only.

### The lock-out guard on every step

In the first slice, two step types carried a guard delay, and a reboot cleared their change because it lived only in the running state. In this slice, step types write files that a boot reads (`sysctl.d`, `modprobe.d`, `sshd_config.d`, the firewall files), and several can cut the tool's way in: SSH, PAM through `faillock` and `login.defs`, `sudo`, the shadow file through `file_restrict`, mounts. So from CL7:

*   **Every `apply` takes a guard delay** (30 to 3600 seconds, the first slice's `guard_delay_seconds`), and the helper starts the transient reverse timer for every step type. The gateway sends `confirm` after the health checks pass, as it does for the first slice's two guarded steps.
*   **`helper/seawall-guard.service`** is installed with the helper. It is a static unit, `DefaultDependencies=no`, `After=local-fs.target`, `Before=sysinit.target systemd-sysctl.service systemd-modules-load.service ssh.service seawall-firewall.service` [Assumption A1], and runs `seawall-helper reverse --boot`. That form reverses every saved state that has no confirm marker, newest first, and leaves the `reverse-failed` marker for any it cannot reverse. So a change that was applied but not confirmed before a reboot is gone before SSH, the kernel settings, the module rules or the firewall files take effect.
*   The executor can send `reverse --boot` too, through the existing `reverse *` rule. Its worst effect is to reverse unconfirmed changes, which the executor can already do one by one.
*   A confirmed change stays across a reboot. That is the fix's purpose.

### The firewall boot unit

`helper/seawall-firewall.service` (Q5), installed with the helper, loads each file in `/etc/seawall-target/nftables/` with `nft -f` at boot. It has `After=nftables.service`, so it loads after Debian's `nftables.service` flushes the ruleset at boot, `ReloadPropagatedFrom=nftables.service` with an `ExecReload=` that loads the files again, and `PartOf=nftables.service`, so a restart of `nftables.service` restarts it and loads them again [Assumption A9]. A stop of `nftables.service`, or a flush by any other means, removes the tables. The check `firewall-seawall-tables-loaded` reads `seawall_tables`, is a finding while a file's table is missing, and has `retest = "always"`.

### Health types

The first slice's `ssh_reconnect` runs after every step, first. It tests the SSH login of `seawall-read`, PAM's account and session stacks for it, `sudo` and the helper, so it covers the tool's own path through what `sshd_set`, `sudo_default_set` and `config_set` change. The new types:

*   **`ports_unchanged`.** Before the step, the fix flow reads `listening_ports` and opens a TCP connection from the tool's machine to each non-local TCP port, at most 64 ports, 8 at a time, 10 seconds each. After the step, every port that listened still listens, and every port that accepted a connection still accepts one. The plan's expected closed ports are left out. It fails with `port_lost` and the port.
*   **`units_unchanged`.** Before the step, the fix flow reads `active_units`. Ten seconds after the step, it reads them again. It fails with `unit_lost` and the unit when a unit that was active is now `failed`, when a unit of a long-running type (`simple`, `exec`, `forking`, `notify`, `dbus`, `notify-reload`) was active and is now inactive, when its sub-state is `auto-restart`, or when its `NRestarts` rose. Units of type `oneshot` are left out, so `apt-daily`, `man-db`, `logrotate` and `fstrim` cannot fail it by ending. The plan's expected stopped units are left out.
*   **`fact_value`.** Reads one fact through the helper after the step and compares it with the plan's value. It fails with `value_differs`.

| Health type | From |
| --- | --- |
| `ssh_reconnect`, `tcp_connect` | First slice |
| `ports_unchanged`, `units_unchanged`, `fact_value` | CL7 |

The health types of each step type are fixed in `crates/protocol`. A check cannot name, add or remove them. The plan stores the "before" reads, so the record holds what the health check compared.

| Step type | Health types |
| --- | --- |
| `ssh_disable_password_login`, `account_lock`, `sshd_set`, `sudo_default_set`, `account_lock_empty`, `account_nologin` | `ssh_reconnect` |
| `sysctl_set`, `service_disable` | `ssh_reconnect`, `ports_unchanged`, `units_unchanged` |
| `config_set` | `ssh_reconnect`, `units_unchanged`, and `fact_value` of the unit that the after-action restarts or signals |
| `file_restrict`, `glob_restrict`, `logfile_restrict`, `kmod_disable`, `mount_option_add` | `ssh_reconnect`, `units_unchanged` |
| `service_enable` | `ssh_reconnect`, `fact_value` of the unit |
| `audit_rules_add` | `ssh_reconnect`, `fact_value` of `unit auditd.service` |
| `firewall_restrict_port` | `ssh_reconnect`, `tcp_connect` (as in the first slice) |
| `firewall_default_drop` | `ssh_reconnect`, `ports_unchanged` |

### Watch period

A failure can show later than the health window: a crash-looping unit that restarts after a minute, a module that a service loads at its next start, a firewall rule that stops a protocol used once an hour. From CL8, an approver can add a watch period to a fix.

*   `fix_approve` takes `watch_hours`, 0 to 72, default `watch_hours_default` of the configuration file (default 0). The command line's `--watch <hours>` sets it.
*   After `confirm`, the gateway re-runs the step's health types against the plan's "before" reads every 15 minutes until the period ends. It reads the facts in one batch per run.
*   When one fails, the gateway reverses the fix through the first slice's `fix_reverse` path, as the approver chose by setting a watch, and writes an `outcome` line with state `watch_failed`, the health type and its reason. When the period ends with every run passing, it writes an `outcome` line with state `watch_passed`.
*   A watch survives a gateway restart: the gateway rebuilds the open watches from the record at start.
*   The fix card names the failures that a watch cannot see, such as `noexec` on `/tmp` breaking a package's install script at the next upgrade weeks later.

### Check format

A check is a `[[check]]` entry of an area file. The area file's `[defaults]` table gives keys that each check inherits unless it sets them. `crates/checks` refuses an unknown key at any level, as in the first slice.

```toml
[defaults]
area = "sysctl"
distributions = ["debian 13", "ubuntu 24.04"]
profiles = ["baseline", "strict"]
exposure = "hardening"

[[check]]
id = "sysctl-ipv4-forwarding-off"
title = "The kernel does not forward IPv4 packets"
class = "reversible"
profiles = ["strict"]
advice = "A router or a container host needs forwarding. Leave this check out of its profile or record an exception."
read = [
  { fact = "sysctl", argument = "net.ipv4.ip_forward", finding_when = { not_equals = "0" }, unset_is = "finding" },
  { fact = "sysctl_persisted", argument = "net.ipv4.ip_forward", finding_when = { not_equals = "0" }, unset_is = "finding" },
]
fix = { step = "sysctl_set", setting = "net.ipv4.ip_forward-0" }
```

The keys:

*   `id` matches `^[a-z0-9][a-z0-9-]{0,63}$` and is unique across the library. An id never changes and is never reused, because the record names it.
*   `title` is 1 to 100 characters, in Seawall's own words.
*   `area` is the area file's name without `.toml`, one of the 17 of "The areas".
*   `class` is `reversible` or `human-only`.
*   `exposure` is `initial-access`, `privilege-escalation`, `detection` (logging and audit) or `hardening`.
*   `distributions` lists values of `os_release`. `profiles` lists `baseline`, `strict` or both.
*   `read` lists 1 to 8 reads. Each has `fact`, `argument` when the fact takes one (two words for `config_value`, written `"journald Storage"`), `finding_when` with one comparison, and `unset_is` (`finding` or `clean`), required when the fact can print `unset`, `absent`, `none` or `not-found`. A read can also have `finding_when_by_distribution`, a table from distribution to comparison.
*   `combine` is `any` (a finding when any read is a finding, the default) or `all`. `all` serves checks such as "no time daemon runs", which reads `unit chrony.service` and `unit systemd-timesyncd.service`.
*   `retest` is `findings` (the default: the re-test timer re-runs the check while it has a closed finding, as in the first slice) or `always` (the re-test timer runs it on every target each time). `always` serves checks whose state can change without a fix: `firewall-seawall-tables-loaded`, `kernel-reboot-pending`, `package-below-fixed` and the advisory data checks.
*   `requires` lists check ids. The loader refuses a cycle. When a required check is not `clean` on the target, this check is `not_checked` with `requirement_not_met` and the id, and counts as its requirement counts ("Exit codes"). A required check outside the target's profile is still read for the requirement, and writes its line with the profile marked `requirement`. The audit rule checks require `audit-active`.
*   `fix` has `step`, which can be a staged step type, and its table key (`setting`, `path`, `glob`, `unit`, `module`, `ruleset`, `mount` and `option`). For a gated step, the argument is the account name or path of the finding's result. For `firewall_default_drop`, the ports come from `listening_ports` at plan time, and the fix card shows them. `Check::plan` derives the plan's expected closed ports and stopped units per step type: `service_disable`, the entry's units and the ports that `listening_ports` gives those units. `firewall_restrict_port`, the port. `firewall_default_drop`, every non-local listening TCP port missing from the list. Every other step type, none.
*   `advice` is 1 to 600 characters in Seawall's own words: what a person does about a human-only finding, or what can break for a reversible one.
*   `evaluator` replaces `read` for the three advisory checks whose logic is code in `crates/checks`, from a closed list defined in [check_library_advisories.md](check_library_advisories.md).
*   `refs` and `refs_reason`: defined in [check_library_profiles.md](check_library_profiles.md).

The comparisons are a general closed list. Facts arrive normalised, so no comparison parses a file:

| Comparison | A finding when |
| --- | --- |
| `equals`, `not_equals`, `in`, `not_in` | The value is, or is not, the given value or one of the list |
| `int_below`, `int_above` | The value is a whole number below or above the bound. Another value is `check_failed` with `unexpected_value` |
| `mode_exceeds` | The mode field has a bit outside the given mode |
| `owner_not`, `group_not_in` | The owner or group field differs |
| `word_missing`, `word_present` | The word is missing from, or present in, the value split on blanks and commas |
| `list_has_any` | The value split on commas holds any given word |
| `has_line`, `lacks_line` | A line equals, or no line equals, the given text |
| `any_line`, `no_line` | Any line, or no line, matches every field comparison of the table, by field number. A field comparison is one of the comparisons above |
| `not_empty` | The fact printed a line other than `none` |
| `duplicate_field` | Two lines share the value of the given field |
| `version_below` | Packages only: the installed version is below the given Debian version. The first slice's `package-below-fixed` keeps it with its two written fixed versions in CL2, and CL5 replaces that check's `read` with `evaluator = "advisories_below_fixed"`, so no comparison reads advisory data |

That makes 19 comparisons.

The comparison must fit the value form of its fact, which `crates/protocol` gives. The loader refuses, for example, `mode_exceeds` on `sshd_option`.

### Profiles

The two built-in profiles come in CL2, so every later milestone runs on a defined profile:

*   **Membership.** A check is in `strict` always. It is in `baseline` when its fix, or for a human-only check the change its advice asks, cannot stop a service that the server runs on purpose. A check whose advice names a server role that needs the opposite setting (a router, a container host, a server that mounts removable media or runs snaps) is `strict` only. Each check's `profiles` key states the result, and the review of each area file checks it against this rule.
*   **Choice.** The scope file's `profile` key per target, default `baseline`. `seawall check --profile <name>` overrides it for one run. Each `check` line records the profile. The range's scope files set `strict`.
*   **Custom profiles** are in [check_library_profiles.md](check_library_profiles.md), from CL6.

### The areas

For each area: the number of checks, the facts, the reversible steps, the human-only checks and why, and the milestones of detection and fix. Detection of checks that read `scan` is in CL4, the rest in CL3.

| Area | Checks | Facts | Reversible steps | Human-only, and why | Detect / fix |
| --- | --- | --- | --- | --- | --- |
| `ssh` | 34 | `sshd_option`, `sshd_match_keywords`, `file_meta`, `glob_meta`, `ssh_password_login` | `sshd_set`, `ssh_disable_password_login`, `file_restrict`, `glob_restrict` | `AllowUsers` and `AllowGroups`: the people are the site's, and a wrong list locks out its administrators. A setting that a `Match` block overrides: the steps write global drop-ins only | CL3 / CL7 |
| `sudo` | 10 | `sudo_defaults`, `sudo_rules`, `file_meta`, `glob_meta` | `sudo_default_set` (`use_pty`, `logfile`, `timestamp_timeout`) | `NOPASSWD` and `!authenticate` rules: removing a rule can break automation the tool cannot see. Who can use `su`: the site's choice | CL3 / CL7 |
| `accounts` | 32 | `accounts`, `groups`, `config_value` | `config_set` (`PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE`, `ENCRYPT_METHOD`, `UMASK`, `INACTIVE`), `account_lock`, `account_lock_empty`, `account_nologin` | Aging of existing accounts: a maximum age on an old password expires it at once. UID 0 other than root, duplicate UIDs, GIDs and names, members of `shadow`: a person decides which account is wrong. The root password | CL3 / CL7, CL8 |
| `pam` | 21 | `pam_stack`, `config_value` | `config_set` of `pwquality` (drop-in) and `faillock` (line) | Adding or removing a PAM module, or removing `nullok`: PAM governs every login path, the console included, and `ssh_reconnect` tests only the tool's key login. Debian's `pam-auth-update` also rewrites the files. The `config_set` checks require the module check | CL3 / CL7 |
| `sysctl` | 36 | `sysctl`, `sysctl_persisted` | `sysctl_set` | None | CL3 / CL7 |
| `kmod` | 15 | `kmod` | `kmod_disable` | A module in use: unloading it breaks its user. The finding stays, and the advice says so. `squashfs` while `snapd` runs | CL3 / CL7 |
| `files` | 32 | `file_meta`, `glob_meta`, `scan` (class `log_file`) | `file_restrict`, `glob_restrict`, `logfile_restrict` | None among the listed paths. A log file that `logrotate` recreates wide returns, and the advice names its `create` line | CL3, CL4 / CL7, CL8 |
| `scans` | 5 | `scan` | None | A setuid file that no package owns or that differs from its package is a sign of compromise or a local install: a person investigates, and a change destroys evidence. World-writable files, folders without the sticky bit and files without an owner belong to the site's users | CL4 / none |
| `services` | 36 | `unit` | `service_disable`, `service_enable` | Removing the package, which the benchmarks ask: a non-goal. `service_disable` stops and masks instead, and the advice names the package | CL3 / CL8 |
| `time` | 7 | `time_sync`, `unit`, `config_value` | `service_enable`, `service_disable` of a second daemon | The time servers: they are the site's | CL3 / CL8 |
| `logging` | 10 | `config_value`, `unit` | `config_set` of `journald` (`Storage`, `Compress`, `ForwardToSyslog`), `service_enable` of `rsyslog` | The remote log host: the site's | CL3 / CL7, CL8 |
| `audit` | 36 | `audit_status`, `audit_ruleset`, `audit_ruleset_persisted`, `config_value`, `kernel_cmdline`, `unit` | `audit_rules_add`, `config_set` of `auditd` (`max_log_file`, `max_log_file_action`), `service_enable` | Installing `auditd`: a package change. Immutable rules: only a reboot reverses them. Rules for privileged commands: per target, from its setuid files. Actions that halt the system or mail an administrator: an availability decision and the site's mail. `audit=1` and `audit_backlog_limit` at boot: they need a reboot | CL3 / CL8 |
| `cron` | 11 | `file_meta`, `unit` | `file_restrict`, `service_enable` of `cron` | `cron.allow` and `at.allow`: creating them stops the jobs of every user not listed | CL3 / CL7, CL8 |
| `mounts` | 26 | `mount`, `mount_persisted` | `mount_option_add`, if CL2 confirms A2 | A separate partition for `/tmp`, `/var`, `/var/tmp`, `/var/log`, `/var/log/audit` or `/home`: no reverse. Until CL2 settles A2, the option checks are human-only too | CL3 / CL8 |
| `firewall` | 8 | `firewall_input`, `listening_ports`, `listening`, `seawall_tables` | `firewall_default_drop`, `firewall_restrict_port` | A target with ufw or firewalld active: advice in that tool's terms | CL3 / CL8 |
| `boot` | 18 | `file_meta`, `grub_password`, `kernel_cmdline`, `banner`, `apparmor`, `limits`, `config_value`, `apt_setting` | `file_restrict` of `grub.cfg`, `config_set` of `coredump` and a `limits.d` drop-in, `sysctl_set` of `fs.suid_dumpable` | The bootloader password: a secret. AppArmor at boot and enforce mode: a reboot, and enforce mode can stop a program. Banner text: the site's legal text. Automatic security updates: they upgrade packages | CL3 / CL7 |
| `packages` | 5 | [check_library_advisories.md](check_library_advisories.md) | None | Upgrades are a non-goal | CL5 / none |

The counts come from [check_library_catalogue.md](check_library_catalogue.md) and add up to 342: 226 with a reversible fix and 116 advice only. The catalogue holds the row of each check.

### Keeping checks true to the distribution

1.  **Each check names its distributions.** A check runs only on the `os_release` values it lists, and writes no line elsewhere. An expected value that differs between distributions is written in `finding_when_by_distribution`.
2.  **Default-machine expectations.** The range's `default` machine of each distribution is the pinned cloud image with only the helper and its accounts installed. The range test runs every check on it and compares the states with `checks-library/expected/<distribution>.toml`. A new image, a new snapshot or a changed check that changes a state fails the `integration` job until the file changes in the same pull request.
3.  **Planted and clean machines.** Each check is planted on the `planted` machine and made clean on the `clean` machine of every distribution it lists.
4.  **A weekly drift job.** `.github/workflows/drift.yml` runs once a week and on demand, with `permissions: contents: read, issues: write`. It runs `range/up.sh --drift`, which boots the newest release build of each cloud image with the current distribution archive as the `default` machines only, and `seawall-range-test --case default-expected`. A difference fails the run, and the job then opens or updates one GitHub issue titled "Distribution drift" that names the checks, so a maintainer is notified. GitHub disables scheduled workflows after 60 days without repository activity, so `CONTRIBUTING.md` lists both scheduled jobs and how to re-enable them.

A new distribution release is a new value of `os_release`: three range machines, an expectations file, a `distributions` entry on each check that holds for it, advisory data and mapping files. CL9 is the first.

### Changes to the gateway's check flow

*   **Runs.** A `check` request writes a `run` line with state `started`, the targets, the profile of each and a new `corr`, and answers at once with `{"ok":true,"corr":<id>,"targets":[…]}`. When the last target is done, the gateway writes a `run` line with state `complete`, or `stopped` after `seawall stop`.
*   **Targets one after the other**, in scope-file order, as the first slice defines. One SSH connection per target, one `inspect batch` call on it ("Batched reads").
*   **One read per fact and argument**, shared by every check that needs it, written once as a read line.
*   **A deadline per target.** `check_deadline_seconds` (default 900) bounds one target, connection included. When it passes, the gateway closes the channel, and every check whose reads did not all arrive is `check_failed` with `deadline`. The batch's own deadline (280 seconds) and the channel timeout (300 seconds) keep a normal batch well inside it.
*   **Evidence rule.** A check is `clean` only when every read it needs arrived complete and, for advisory checks, the data is fresh. Partial evidence can still prove `finding`: a scan class with a line, or one failing read of a multi-read check with `combine = "any"`.
*   **Following a run.** `{"op":"status","corr":<id>}` answers with the run's state, each target's progress and counts per state, and `exit`, the exit code that "Exit codes" gives for the lines so far. `"results":true` and `"target":<name>` add the results of that target's check lines, up to the first slice's 16 MiB response limit. `seawall check` prints the `corr`, asks `status` every 2 seconds, prints each target's counts as it finishes, and exits with the run's `exit` when the run is complete. Each request has the first slice's per-request timeout, so no long read timeout is needed. An interrupted command line leaves the run going, and `seawall status --run <corr>` follows it again.
*   **Current state.** The current state of a target is the set of its lines in its latest complete run. `status` without `corr`, `report`, `fix_plan` and the re-test timer read the current state. So a profile change takes effect at the next complete run, and the lines of checks no longer in the profile stop counting.
*   **Re-test.** The first slice's re-test timer re-runs the checks behind closed findings. It also runs every check with `retest = "always"` on every target, as one run.
*   **Time and load.** CL3 measures a full `strict` run of one range target without `scan`. Its pass condition is at most 120 seconds and one `sudo` entry in the target's authentication log per run.

### Exit codes

`seawall check` (from the run), `status` and `report` (from the current state) exit 0 when every line counts as accepted, and 1 otherwise. A line counts as accepted when it is:

*   `clean`;
*   `finding` with an exception that covers every one of its items (from CL6, [check_library_profiles.md](check_library_profiles.md));
*   `not_checked` with `requirement_not_met`, when the required check itself counts as accepted.

Every other line gives 1: `finding` without a full exception, `check_failed` (with any reason, `deadline` included), and `not_checked` with `scan_incomplete` or `helper_too_old`. A check of another distribution writes no line and does not count. The rule is one function, `counts_as_accepted(line, target_state, covers)` in `crates/checks` (CL2 "Interfaces"), which the gateway calls at answer time for every answer, with the exceptions active at that moment. So an exception that expires or is removed makes its finding count again from the next answer, and an exception added after the last run counts at once. The command line exits with the `exit` value the gateway sends.

### Approving several plans

*   **Plan request** (CL7, in the gateway and the command line together). `{"op":"fix_plan","target":<name>,"select":{"area":<area>}}`, or `{"check":<id>}`, or `{"all":true}`, next to the first slice's form with one finding. It makes one plan for each item of each reversible `finding` of the target's current state that matches, leaves out items that an exception covers, and lists the human-only matches and the staged ones with their advice. Each plan has its own block. No match gives `{"ok":true,"plans":[],"advice":[]}`. The command line's form is `seawall fix plan --target <name> (--area <area> | --check <id> | --all)`.
*   **One plan running per target.** The first slice's rule "one plan per target at a time" becomes "one plan running per target at a time": approved plans wait, in the order given, and `fix_plan` can make plans while others wait.
*   **Approval.** `fix_approve` takes `plans`, a list of 1 to 64 signed entries of one target. A list with plans of two targets is `malformed_request`. The gateway checks every signature first and refuses the whole request on the first failure. It then writes one `approval` line per plan, answers with a `corr` for the group, and applies the plans one at a time through the M2 flow. The command line follows the group through `status` as it follows a run.
*   **What stops the group.** A plan whose turn comes after its expiry gets an `outcome` line `not_started` with `plan_expired`, and the group goes on. A plan that the helper or the executor refuses without a change (exit 64, or exit 1 such as `busy`) gets its first-slice outcome, and the group goes on. A plan that changed the target and did not end `applied`: a reversed plan after a failed health check, exit 2, or `no_result`, stops the group. Each plan after it gets an `outcome` line `not_started` with `run_stopped`, and its approval is withdrawn: a later run needs new signatures. `seawall stop` stops the group between two plans in the same way, with reason `stopped`.

### Configuration file

The gateway keeps the first slice's `/etc/seawall/config.toml`, its path and its loader's rules (at most 64 KiB, unknown keys refused, `config_invalid` when missing or invalid). CL2 moves the loader from `fix_flow.rs` into `crates/gateway/src/config.rs`, unchanged, and every key below is read there. The record folder comes only from the `--record` argument. Tests pass the file's path the way M2's tests do.

| Key | Type and range | Default | Required | From |
| --- | --- | --- | --- | --- |
| `guard_delay_seconds` | Integer, 30 to 3600 | None | Yes | First slice |
| `plan_expiry_seconds` | Integer, 1 to 604800 | None | Yes | First slice |
| `record_dir`, `record_file_bytes` | Allowed and ignored, as in the first slice | | No | First slice |
| `check_deadline_seconds` | Integer, 60 to 3600 | 900 | No | CL2 |
| `profiles_dir` | Absolute path | `/etc/seawall/profiles` | No | CL6 |
| `watch_hours_default` | Integer, 0 to 72 | 0 | No | CL8 |
| `[advisories]` | Table, [check_library_advisories.md](check_library_advisories.md) | | No | CL5 |

### Record

The owner set the record versions in build order: this slice writes version 2, the domain assessment slice 3, the models slice 4. CL1 defines the whole of version 2 below at once, so later milestones write lines that a CL1 reader already accepts.

*   **Version per line.** `crates/evidence` gets `VERSION = 2` (the version the writer uses for new events) and `MIN_VERSION = 1`. `Event` gets a field `version`, set to `VERSION` by `Event::new` and to the line's `v` by the reader. The writer writes each event's own `version` in `v`, so a later slice can write version 3 lines beside older ones. The reader and `verify_chain` accept every `v` from `MIN_VERSION` to `VERSION` and check each line's kind, state and fields under the rules of its own version: `Kind::allows(version, state)` and `Kind::exists_in(version)`. `scripts/verify_chain.py` does the same with one table per version. The 13 keys and the chain do not change.
*   **Kinds**, version 2: the 7 of version 1, and `run`, `read`, `exception` ([check_library_profiles.md](check_library_profiles.md)) and `data_import` ([check_library_advisories.md](check_library_advisories.md)). As in version 1, only `check` and `outcome` lines carry a state. CL1 defines every field and reason of the four kinds below, so CL5 and CL6 only write lines that the CL1 reader and `scripts/verify_chain.py` already accept, and document their behavior.
*   **States**, version 2: the check states of version 1. The outcome states of version 1 and `not_started`, `watch_passed` and `watch_failed`.
*   **New fields live in `outputs`.** `run`: `phase` (`started`, `complete` or `stopped`), `targets`, `profiles`. `read`: `fact`, `argument`, `status`, and `value` when it is at most 16 KiB, or `value_head` (its first 16 KiB), `bytes` and `sha256`. `check`: `profile`, `reads` (the `seq` of each read line used), `results` (at most 200 items, or 500 for packages, then `result_count`), `reason`, `exceptions` (the `seq` of each exception line that covered items at write time) and `uncovered_items` (the item keys that no exception covered then). `exception`: `component` `gateway`, `target` the target's name, `corr` a new correlation id per request, `action` `add` or `remove`, `inputs` with `check`, `items` (a list of item keys, or `["*"]` for every item), `reason` (1 to 600 characters), `expires` (a date, `YYYY-MM-DD`) and `by` (the approver's user name) for `add`, or `exception` (the `seq` of the line it removes), `reason` and `by` for `remove`, and `outputs` empty. Expiry writes no line: it is evaluated at answer time. `data_import`: `component` `gateway`, `target` the release (`debian-13`, `ubuntu-24.04`), `corr` per import request, `action` `import`, `inputs` with `generation` (the folder name), `outputs` with `url`, `sha256`, `fetch_time`, `feed_time` (or `null`), `data_time`, `entries` and `form_version`. `approval`: `key_id`, `key_fingerprint`, `block_sha256`, `signature`, `watch_hours`. Plan lines: `block`. Gate lines: `expected` (`{"current":{"x86_64":<hex>,"aarch64":<hex>},"previous":{...}}`), `helper_arch`, `helper_version`. Version 1 gate lines, written until CL1, keep `expected` as one hex string (CL0 "Interfaces"). `placed`: `files`, the paths a step wrote (CL7).
*   **Reasons**, version 2, in `outputs.reason`: `requirement_not_met`, `scan_incomplete`, `owner_lookup_failed`, `deadline`, `helper_too_old`, `read_failed`, `unexpected_value`, `fix_not_yet_available`, `profile_invalid`, `no_advisory_data`, `advisory_data_stale`, `run_stopped`, `stopped`, `plan_expired`, the signature reasons of "Approver-signed plans", `not_allowed_here`, `allow_file_invalid`, `busy`, `port_lost`, `unit_lost`, `value_differs`, and for CL5 and CL6 `advisory_parse_failed`, `unknown_check`, `unknown_item`, `exception_invalid`, `profile_unknown` and `owner_lookup_failed`. `docs/evidence-schema.md` lists them with their kinds.
*   **Size.** Estimate for one full `strict` run of one target: about 250 read lines of about 450 bytes, four or five capped at 16 KiB, and 342 check lines of about 500 bytes, about 390 KiB. About 8 MiB for 20 targets. The first slice's rotation at 16 MiB holds. CL3 measures the real sizes on the range and records them, and measures `status` on a record of 1 GiB. If that takes more than 30 seconds, the owner decides on an index, which the first slice rejected.

### Threat model

The first slice's table holds, with these changes:

| If this is compromised | The attacker can now also | The attacker still cannot |
| --- | --- | --- |
| The gateway service | Read more facts: account names and shells, group members, sudo rules without arguments, PAM stacks, setuid files, installed packages, listening ports, units. Narrow a scan with excluded paths, which the read line records. Build plan blocks for approvers to sign | Read a password hash, a key, a credential or a file outside the tables. Run anything but the helper's modes. Apply a change: it has no approver key |
| The executor service | Reverse or keep (confirm) changes that an approver signed. Run `reverse --boot` | Apply an unsigned or altered plan, replay a signed one, or use it on another target. Run an arbitrary command. Follow a symbolic link to another file |
| The tool machine's root | Everything above. When an approver signs on the tool's machine with a key file, steal that key and passphrase and sign any table entry | Sign without the key when approvers sign off the machine or with a hardware key that needs a touch |
| An approver's key | Sign any plan for every target where it is enrolled, until it is removed there | Reach a target without the gateway's and executor's keys, or apply a step outside the tables |
| A check file in a merged pull request | Name a table entry that approvers then sign. Turn a finding into a false clean through a wrong comparison | Reach a target without the helper's tables and a signature. A pull request needs review, the range test, and for a table change the spec review of AGENTS.md rule 3 |
| The helper has a flaw | Possibly run code as root on that target | |
| Advisory data | See [check_library_advisories.md](check_library_advisories.md) | Change a target |

Every step type runs under the lock-out guard from CL7, with the boot-time reverse. `docs/threat-model.md` lists, per table entry, the worst effect of a signed change, such as `net.ipv4.ip_forward` to 0 stopping routing on a router.

The Rust helper removes shell parsing from root code. It adds a dependency surface: `rustix`, `sha2` and `ed25519-dalek` run as root. `cargo deny` and AGENTS.md rule 20 apply to them, and O4's outside review covers them.

### Testing

**In `scripts/check.sh`, with no range:**

*   `crates/protocol` unit tests: every argument form at its edges, every parser on its fixtures (drop-in order, `@include`, `@includedir`, globs in `sysctl.d`, line continuations), every secret in the fixtures left out, the plan block's form, `SSHSIG` parsing, and Ed25519 and hardware-key signatures checked against fixed vectors made with `ssh-keygen -Y sign`.
*   `crates/helper/tests/refused_input.rs`: every refused case of the first slice and of every new fact, step and signature reason, run on the library's argument and plan checks, on every host. `crates/helper/tests/binary.rs`, Linux only: runs the built binary on each refused case and checks exit 64, no standard output and one stderr line, and on each accepted case, read-only or write, and checks that its exit is not 64. As root, it fails unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then it skips the accepted write cases.
*   `crates/helper/tests/dependencies.rs`: the direct dependencies.
*   `cargo run --locked -p xtask -- helper-build --check`: the reproducible build [Assumption A6].
*   `cargo run --locked -p xtask -- release-check`, from CL6: builds the gateway as packaging builds it and fails when the binary contains any test-only name (`SEAWALL_TEST_NOW`, `SEAWALL_TEST_FAULT`, `SEAWALL_TEST_WATCH_INTERVAL_SECONDS`, and every later name with the `SEAWALL_TEST_` prefix), so the `test-faults` feature never reaches a release.
*   `crates/checks` tests: the format and its refusals. The library (unique ids, table keys that exist, every table entry of an implemented step used by a check, no `requires` cycle, the cap on untested checks). `plant_tests.rs`, which evaluates every check on the planted and clean values of its entry in `range/plants.toml` for each distribution it lists, so a new check needs no new test code. `counts_as_accepted`.
*   `crates/evidence` tests: `lines_are_checked_under_their_own_version` (a version 1 line with a version 2 kind is refused, a version 2 `read` line is accepted, a file of mixed lines verifies, and `Event.version` round-trips through write and read).
*   The tests of the companion documents.

**In the `integration` job, before the range:** `scripts/check-integration.sh` runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl`, with `qemu-aarch64` as the target runner and the binfmt entry of `qemu-user-binfmt` [Assumption A7], so the aarch64 helper runs its tests.

**On the range.** The range has six machines from CL2: `debian-planted`, `debian-clean`, `ubuntu-planted` and `ubuntu-clean` keep the first slice's names, ports 2201 to 2204 and plants, and `debian-default` and `ubuntu-default` are on 2205 and 2206, 1 GiB each [Assumption A4]. A plant that conflicts with another, such as "no time daemon runs" and "two time daemons run", goes into a named variant.

The Rust test `seawall-range-test --run <run folder> [--distribution <d>] [--case <name>]` (crate `crates/range-test`) holds every range case from CL2. CL0 task 10 creates it with `refused-forced`. CL1 adds the signed-plan cases. CL2 ports the cases of `range/test-m1.sh` and of M2's range test into it under their names and deletes the two shell files, so the range has one test program. It talks to the gateway and the command line as `test-m1.sh` does, and reads or changes a machine's state through the range-only administration key that `range/up.sh` sets up from CL1. That key exists only on range machines.

| Case | What passes | From |
| --- | --- | --- |
| `signed-plans` | On `debian-planted`: a plan signed with the range's test approver key applies. An unsigned plan, a plan with changed arguments, a plan past its `not-after`, the same signed plan sent again after its reverse, a plan signed by a key that is not enrolled, and a plan for another target's host key are each refused with exit 64 and their reason, and the SHA-256, mode, owner and inode of the step's object are unchanged | CL1 |
| The cases of `test-m1.sh` and M2's range test | As in the first slice, with signed approvals | CL2 |
| `default-expected` | Every check on each `default` machine has its expected state | CL2 (4 checks), CL3, CL4, CL5 |
| `detect` | Every check that does not read `scan` is `finding` on the `planted` machine or its variant and `clean` on the `clean` machine of each distribution it lists | CL3 |
| `time` | A full `strict` run of `debian-planted` without `scan` takes at most 120 seconds and adds one `sudo` entry to its authentication log | CL3 |
| `scan` | The planted setuid, world-writable, sticky, unowned and `DynamicUser` files give the right classes. 200000 planted files under `/srv` give `complete` within 240 seconds. An excluded path is not walked | CL4 |
| `fix-<step type>` | For every step type, the first slice's three included: the fix closes the finding. The reverse restores the fact and the SHA-256, mode, owner and inode of every object. A forced failure of each health type reverses it | CL7, CL8 |
| `guard-reboot` | A signed `sysctl_set` of a `net.` key and a signed `firewall_default_drop` without the tool's port, each followed by a reboot inside the guard delay: after the boot, the change is reversed and the tool's port answers | CL7, CL8 |
| `two-keys` | Two `config_set` plans on two keys of `login.defs`: the second gets `busy` until the first is confirmed, and each reverse restores its own bytes | CL7 |
| `group-run` | Three signed plans with a forced health failure in the second: the first applied, the second reversed, the third `not_started` | CL7 |
| `symlink-swap` | A log file replaced by a link to `/etc/shadow` between apply and reverse: the reverse exits 2 and `/etc/shadow` keeps its mode | CL8 |
| `delayed` | A unit planted to crash 30 seconds after start: `units_unchanged` fails on `auto-restart` or `NRestarts`. `kmod_disable` of `squashfs` is refused while `snapd` runs. A target under `firewall_default_drop` renews its DHCPv4 lease | CL8 |
| `watch` | A fix with a 1-hour watch and a forced health failure at the second watch run is reversed, with `watch_failed` | CL8 |
| `refused-forced` | Every refused case of `refused_input.rs`, sent through the forced commands of both accounts, gets exit 64 or `sudo`'s refusal | CL0 |

**Test-only switches.** `crates/gateway` has a Cargo feature `test-faults`, off by default and never passed by packaging, created in CL6 with the test clock `SEAWALL_TEST_NOW` ([check_library_profiles.md](check_library_profiles.md)). CL7 adds `SEAWALL_TEST_FAULT=<health type>[:<run>]`, which makes that health type fail once, at the given watch run. CL8 adds `SEAWALL_TEST_WATCH_INTERVAL_SECONDS`, which shortens the watch interval. `seawall-range-test` builds a second gateway with the feature from CL6.

**CI size.** CL2 measures the `integration` job with six machines, and each later milestone measures it again (RT1). If it exceeds 60 minutes, the job becomes a matrix per distribution, each leg running `seawall-range-test --distribution <d>`, with a final job named `integration` that needs both, so `scripts/merge.sh` still waits for one name (AGENTS.md rule 8). CL9 adds three machines and is measured again.

### Range formats

*   **`range/machines.toml`.** The flat grammar that `range/up.sh` reads with `awk` stays: one `key = value` per line, scalar values only (a quoted string without quotes or backslashes, a whole number, `true` or `false`). CL2 widens the headers it accepts to `[defaults]`, `[image.<name>]`, `[drift.<image>]`, `[[machine]]` and `[[variant]]`. Each `[[machine]]` keeps `name`, `image` and `ssh_port`, replaces `planted` with `role` (`default`, `clean` or `planted`), and gets `distribution` (`debian 13` or `ubuntu 24.04`) and optionally `second_disk = true` and `boot_kernel`. Each `[[variant]]` has `name`, `distribution` and `checks`, the plant ids it applies, as one string separated by blanks. Each `[drift.<image>]` has `url`, the folder of the distribution's newest daily build, and `sums_url`, its published checksum file.
*   **`range/scope.toml`** lists every machine of `machines.toml`, the `default` machines included, so the check of `up.sh` that both files name the same machines and ports stays as it is. Each target has `profile = "strict"`.
*   **Roles.** `default`: cloud-init creates the Seawall accounts and installs the helper, its sudoers file, the forced-command keys, the approvers file and the guest agent of the admin channel, and nothing else: no timer masking, no package source change, no SSH configuration. The expectations file's header lists these differences from the stock image. `clean` and `planted`: the first slice's provisioning, then the plant script. The half-installed `seawall-range-broken` entry moves from `debian-clean` to `debian-planted`.
*   **The admin channel.** `seawall-range-test` reads and changes machine state through the QEMU guest agent, never through SSH, so the SSH and sudo fixes of CL7 and CL8 cannot cut it off and the machines carry no extra account or sudo rule. Its socket is `<run folder>/<machine>.qga` on the range host (CL1).
*   **`range/plants.toml`.** One `[[plant]]` per check id, with optional `distributions` and `variant`, `planted` and `clean` (lists of actions) and `values` (per read, `planted_value` and `clean_value`, which `plant_tests.rs` evaluates), or `not_on_range` with its reason and `values` only. The actions are a closed list: `write_file` (path, content, mode, owner, group), `append_line` (path, line), `chmod`, `chown`, `remove`, `sysctl` (key, value), `systemctl` (verb, unit), `useradd` (name, uid, shell, password `empty` or `locked`), `groupadd`, `install_package` (name, snapshot version), `modprobe`, `second_disk` (mount point, file system, options), `boot_kernel` (version), `create_files` (folder, count), `move_aside` (path), `crash_unit` (name, seconds).
*   **`checks-library/expected/<distribution>.toml`.** One `[expected]` table of `"<check id>" = "<state>"`. `seawall-range-test --bless-expected` writes it from a range run, for review in the pull request.
*   **Plant scripts and the seed.** `range/up.sh` runs `cargo run --locked -p library-tool -- plants <machine> [<variant>]`, which writes a POSIX `sh` file of fixed commands, and copies it with the helper binary onto the machine's cloud-init disk with `mcopy`. The disk is 16 MiB. `range/provision.sh` runs the script before the helper install. `second_disk` makes `up.sh` attach a 1 GiB disk image from the run folder. `boot_kernel` makes `provision.sh` install that kernel from the snapshot, make it the boot default and reboot once, and `up.sh` waits for the second boot.
*   **Arguments of `up.sh`.** `--distribution <debian-13, ubuntu-24.04 or ubuntu-26.04>` starts only that distribution's machines. `--variant <name> <run folder>` stops the planted machine of the variant's distribution and starts it from a fresh overlay with the variant's plant script, and `--variant-end` restores the base plants. `--drift <run folder>` starts only the `default` machines, from the `drift` image without the snapshot pin, after the image matches `sums_url`, fetched over HTTPS, and prints the image's build id for the drift job's issue.
*   **Scratch scope files.** `seawall-range-test` writes a scratch scope file per case, so a case's profile or `scan_exclude` never changes another case.

### Keeping the library's size manageable

*   **Most checks are data.** 45 facts, 18 step types and 19 comparisons serve the 342 checks of [check_library_catalogue.md](check_library_catalogue.md). A new check in an existing fact and table is a few lines of TOML.
*   **Root code changes are reviewed as root code.** A new fact, step type or table entry changes `crates/protocol` or `crates/helper`. AGENTS.md rule 3 gets a new condition: a change to either crate always needs the spec review. Every target needs the new helper, and the previous-helper rule keeps reads working until it is installed.
*   **Tests over every check, with no code per check**, as above.
*   **Area files and defaults.** An area's shared distributions, profiles and exposure are written once.
*   **Shared reads.** The cost on a target grows with distinct facts, not with checks.
*   **A cap on untested checks.** At most 5% of checks carry `not_on_range`. The library test fails above it.

## Alternatives Considered

### The shell helper, one script or two

*   **Pros**: An operator can read a short shell script. No build, one file for every architecture.
*   **Cons**: About 5000 lines of root shell for this slice, an estimate from the first slice's 1609 lines for 10 facts and steps against 60 here, with configuration parsing in `awk` and `sed`.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q1 in "Open Questions").

### Parse configuration on the tool's machine

*   **Pros**: The helper only prints files, and stays smaller.
*   **Cons**: Whole files leave the target, with every secret they hold. The record grows with file contents.
*   **Reason for Rejection**: Rejected by author: parsing in the helper sends only the value a check needs, and `crates/protocol` tests the same parsers on every host.

### Run OpenSCAP with ComplianceAsCode content on each target

*   **Pros**: Hundreds of rules for Ubuntu 24.04 and Debian exist, with CIS and STIG references, under a BSD license. Remediation scripts exist. Results in SCAP formats.
*   **Cons**: `oscap` runs OVAL content as root. Content from the tool's machine then decides what runs as root, which breaks CG3. Its remediations keep no saved state per change and have no automatic reverse.
*   **Reason for Rejection**: Rejected by author for containment and reversibility. ComplianceAsCode stays a reference for mapping work.

### Wrap Lynis, Wazuh's configuration assessment or CIS-CAT

*   **Pros**: Broad checks without writing them.
*   **Cons**: Each runs its own logic as root and reports in its own terms. CIS-CAT Pro needs a CIS membership. None returns the read values that the record needs.
*   **Reason for Rejection**: Rejected by author for the same reason.

### A generic "run this audit command" fact

*   **Pros**: Every benchmark audit is copied in as a command.
*   **Cons**: The command comes from the tool's machine and runs as root, and it copies CIS text.
*   **Reason for Rejection**: Rejected by author: it removes the trust boundary.

### Ansible roles for the fixes

*   **Pros**: Fixes for most recommendations exist under the MIT license.
*   **Cons**: Python and root on the target, many changes per run, no saved state and no automatic reverse.
*   **Reason for Rejection**: Rejected by author: a fix must be one step the helper can reverse.

### Tables in the tool, values sent to the helper

*   **Pros**: A new setting needs no new helper.
*   **Cons**: The helper can no longer refuse a value. A signed plan still bounds the value, but a stolen approver key then sets any value on any setting.
*   **Reason for Rejection**: Rejected by author: the tables stay where neither the tool nor a key can change them.

### One file per check, or generated check files

*   **Pros**: One file per check: the first slice's form, one diff per check. Generated files: very regular checks.
*   **Cons**: About 280 files, and a shared change touches all of them. Generated files make reviewers read output instead of source.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q2).

### Several targets checked at once

*   **Pros**: A shorter full check of 20 targets.
*   **Cons**: It changes the first slice's order of record lines. With one batch per target, a target takes at most a few minutes, and 20 targets fit in the re-test timer's interval.
*   **Reason for Rejection**: Rejected by author for this slice. CL3 measures the run time. If a run of 20 targets exceeds an hour, a later task adds parallel targets with lines grouped per target.

### One helper call per read

*   **Pros**: The first slice's form. No framing of several outputs.
*   **Cons**: About 250 `sudo` sessions per target and run, each logged in the authentication log that the library tells defenders to keep. Each call pays a `sudo` start.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 ("Batched reads" in "Open Questions").

### Signatures checked by the gateway only

*   **Pros**: No key handling on targets.
*   **Cons**: A compromised gateway or executor skips the check.
*   **Reason for Rejection**: Rejected by author: only a check on the target holds when the tool is compromised.

### A signature format of Seawall's own

*   **Pros**: A smaller parser in the helper.
*   **Cons**: Approvers cannot sign with `ssh-keygen` or with a FIDO hardware key, and cannot sign off the tool's machine with standard tools.
*   **Reason for Rejection**: Rejected by author: `SSHSIG` gives both, and its parsing is small.

### Operator-defined health probes over HTTP or TLS

*   **Pros**: A health check that tests the server's own service, such as a web page.
*   **Cons**: Each target needs its own probe list, and a probe sent from the tool's machine needs network rules of its own. The fixed health types already test ports and units.
*   **Reason for Rejection**: Rejected by author for this slice. The watch period covers the later failures that fixed health types can see.

### An `/etc/fstab` line edit when mount drop-ins fail

*   **Pros**: Mount option fixes even if A2 fails.
*   **Cons**: A wrong `fstab` line shows only at the next boot, where it can stop the boot, and the guard cannot reverse it before.
*   **Reason for Rejection**: Rejected by author for safety: the mount option checks stay human-only if A2 fails.

### Firewall persistence through the distribution's own `nftables.conf`

*   **Pros**: No Seawall unit on the target.
*   **Cons**: An edit of a file that the site owns, which its next change can overwrite, and a reverse that must find its own lines in it.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q5) in favor of the boot unit.

### No narrowing on the target

*   **Pros**: One place, the tables, decides what can change.
*   **Cons**: A site that wants a server to take only some fixes has no way to say so on the server itself.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q6).

### One approval per plan

*   **Pros**: The first slice's form, simpler to follow.
*   **Cons**: About 25 SSH fixes on one server mean 25 approvals and 25 passphrase prompts.
*   **Reason for Rejection**: Rejected by author: a group approval signs each plan separately, so nothing is lost.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Privacy.** The tool sends nothing about targets off its machine. No secret leaves a target.
*   **Load on targets.** One SSH connection and one `sudo` session per target and run, and one file-system walk at the lowest CPU priority and idle I/O class, bounded by 240 seconds.
*   **Rollback.** Every reversible step has a saved state, a guard and a reverse that the range test checks object by object.
*   **Uninstall.** `seawall uninstall` lists the files that the record shows as `placed` and not `removed`, now including the drop-ins, the firewall files, the two boot units and `/var/lib/seawall-target/signed/`. The approvers file belongs to the person who enrolled the keys, and the list names it for them.
*   **Upgrade.** The operator installs the new helper on each target. Until then, the previous helper serves reads, and the executor refuses the target. Check ids never change.

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A check reads the wrong value or judges wrongly | False findings or false clean results | Planted, clean and default machines on both distributions, the drift job, table-driven tests | A setup the range does not have |
| A fix breaks a service that no health type tests | Outage | Signed approval, the fix card's advice, `ports_unchanged`, `units_unchanged`, the watch period, the reverse | A service that keeps running but works wrongly |
| A fix breaks something after its watch period | Outage at a later event: `noexec` on `/tmp` at the next upgrade, `account_nologin` and a service account's monthly job | Fix card advice per setting. `account_nologin`, `noexec`, `squashfs` and `udf` are `strict` only | Depends on the approver |
| An in-place edit of a package's configuration file | The package's next update keeps the edited file and does not install its new defaults (dpkg's conffile rule), and an interactive upgrade asks a question | Drop-ins wherever a folder exists. Line edits only for `login.defs`, `faillock.conf`, `auditd.conf` and `/etc/default/useradd`, named on the fix card | The four files |
| A reboot inside a guard delay | A change that locks the tool out survives the reboot | `seawall-guard.service` reverses every unconfirmed change before the services start. The `guard-reboot` case | [Assumption A1] |
| A stop or flush of the firewall | The port is open again | The boot unit, `PartOf`, the `always` re-test of `firewall-seawall-tables-loaded` | Until the next re-test |
| A helper change | Every target refused until reinstalled | The previous helper serves reads. `scope check` lists the targets on it | No fixes until the new helper is installed |
| A secret reaches the record | It stays in the chained record and its exports, which cannot be edited | Table-keyed reads only, fixture tests with secrets | The operator rotates the secret and records the line's `seq` in an exception note. The record keeps the old value |
| An approver key is stolen or lost | Signed changes on every target that enrolled it | Passphrase or hardware key, offline signing, revocation, plan expiry of at most 7 days | Until the line is removed from each target |
| A target's clock is wrong | Plans expire early or late | The `time` area checks the clock's sync | A clock wrong by more than the plan expiry |
| A flaw in the helper or its dependencies | Code runs as root | Rust with no unsafe code of its own, four dependencies, closed tables, refused-input tests, the spec review, O4's outside review | Not removed |
| The reproducible build breaks | Operators cannot compare | `helper-build --check` in `scripts/check.sh` | A toolchain change, caught by the same check |
| The library outgrows its maintainers | Checks go stale | Data-only checks, the cap on untested checks, expectations, the drift job | One maintainer |
| The range outgrows the CI runner | The `integration` job fails or slows | Measurement in CL2 and CL9, the matrix | [Assumption A4] |
| A scheduled job stops silently | Drift or feed changes go unnoticed | Each job opens an issue on failure. `CONTRIBUTING.md` lists both jobs and how to re-enable them after 60 days without repository activity | A disabled job that nobody re-enables |

--------------------------------------------------------------------------------

## Additional Resources

*   [docs/designs/seawall.md](seawall.md), [helper/install.md](../../helper/install.md), [range/README.md](../../range/README.md), [docs/threat-model.md](../threat-model.md), [docs/m0-answers.md](../m0-answers.md), [docs/evidence-schema.md](../evidence-schema.md).
*   [check_library_advisories.md](check_library_advisories.md) and [check_library_profiles.md](check_library_profiles.md).
*   The `SSHSIG` format: `PROTOCOL.sshsig` in the OpenSSH sources.

## Future Improvements

*   **SCAP result files**, for auditors who import XCCDF results.
*   **A setuid fix** with `dpkg-statoverride`, once a list of binaries that servers do not need is agreed.
*   **PAM stack fixes**, tried first on copies of real servers.
*   **Boot-time settings**, once a fix can include a planned reboot.
*   **More distributions**, in a later slice.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are relative to the repository root. The plan of CL5 is in [check_library_advisories.md](check_library_advisories.md) and the plan of CL6 in [check_library_profiles.md](check_library_profiles.md). Each path belongs to exactly one task of one plan.

### How the tasks are cut

Each task below is one `/task` under AGENTS.md rule 12: one coherent change of a few files, merged on its own, with `scripts/check.sh` and the `integration` job green after the merge. A task names the tasks it needs. A task marked **atomic** cannot be split further without a red merge, and the reason is given. A task marked **gate** changes a gate file of AGENTS.md rule 8, so its pull request body carries `## Gate changes` and needs the owner's `Accepted by: owner <full sha>` comment. A milestone's last task records the pass condition's evidence in `docs/check-library-answers.md` and raises `protocol::MILESTONE`.

These rules hold for every task of the three plans:

1.  **Helper checksums (HS1).** A task that changes `crates/protocol`, `crates/helper`, `crates/xtask`, `Cargo.lock` or `rust-toolchain.toml` also changes `helper/SHA256SUMS` (Modify), written by `cargo run --locked -p xtask -- helper-build`. Without it, `helper-build --check` fails in `scripts/check.sh` and `range/up.sh` refuses the binary. The tasks below list the file only where it is the point of the task.
2.  **Release rotation (HS2).** Only the release task of a version (CL0 task 12 defines it) moves the lines of `helper/SHA256SUMS` into `helper/SHA256SUMS.previous`. Its files: `helper/SHA256SUMS.previous` (Modify) and `docs/install.md` (Modify: the version line). No other task touches `.previous`.
3.  **Mapping and coverage (MC1, from CL6).** A task that changes a check's `read` or `fix`, `range/plants.toml` or `IMPLEMENTED_STEPS` also changes `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml` (Modify) when a status changes, and `docs/coverage.md` (Modify), rewritten by `SEAWALL_BLESS=1 cargo test --locked -p checks --test mapping_tests`. The status test is an equality: the computed status of each mapped rule equals the file's status, so a stale file fails `scripts/check.sh`.
4.  **Milestone number (MS1).** `crates/protocol/src/lib.rs` holds `pub const MILESTONE: u8`, the number of the last milestone whose pass condition has been met: 0 for the first slice, then 0 to 9 for CL0 to CL9. `one_list_matches_the_design` reads each design row's "From" cell: "First slice" is 0, "CLn" is n, and a cell that names two milestones ("First slice, file in CL8") counts its first. A fact or health type row with From at or below `MILESTONE` must exist in `crates/protocol`. A step type row's From is compared with `IMPLEMENTED_STEPS` instead, because CL3 declares every step type. The health type table of "Health types" has a From column.
5.  **Answers (AN1).** `docs/check-library-answers.md` (created in CL0) gets the answer of each assumption that a milestone settles, with the commands and output behind it, in the task that settles it.
6.  **Documents (DOC1).** A task that changes behavior changes the document that AGENTS.md rule 18 names for it: the crate's `README.md`, `checks-library/README.md`, `helper/install.md`, `docs/agents.md`, `docs/evidence-schema.md`, `docs/threat-model.md`, `docs/install.md`, `scripts/README.md`, `README.md`, and for a new crate `crates/README.md` and the crate count of `llms.txt`. The tasks below name the sentence that changes.
7.  **Range time (RT1).** The last task of CL2, CL3, CL4, CL5, CL7, CL8 and CL9 measures the `integration` job's time on three runs and records it in the answers document. Above 60 minutes, a gate task in the same milestone splits the range job into the matrix of "Testing" (per distribution), with `range/up.sh --distribution` (CL2 task 9) and the workflow's `strategy.matrix` (O3).

### Order and dependencies

CL0 starts after the first slice's M2 has met its pass condition. That is this plan's own rule: AGENTS.md rule 12 only requires that a task's dependencies have merged, and CL0 must not change the helper while M2's range test is still being proven against it. Each later milestone starts when the one before it has met its pass condition, in the order CL0 to CL9. Inside CL3, CL4, CL7 and CL8, the tasks follow the initial-access-first order of [check_library_catalogue.md](check_library_catalogue.md) (CG9).

| Milestone | Defined in | Needs |
| --- | --- | --- |
| CL0 Rust helper | This document | M2 |
| CL1 Approver-signed plans and record version 2 | This document | CL0 |
| CL2 Check format, batched reads, built-in profiles and the range test in Rust | This document | CL1 |
| CL3 Configuration checks | This document | CL2 |
| CL4 Scans | This document | CL3 |
| CL5 Packages | [check_library_advisories.md](check_library_advisories.md) | CL4 |
| CL6 Custom profiles, exceptions, mappings and coverage | [check_library_profiles.md](check_library_profiles.md) | CL5 |
| CL7 Reversible fixes, part 1, and the guard on every step | This document | CL6 (exceptions for the selectors, `test-faults` and the clock) |
| CL8 Reversible fixes, part 2, firewall persistence and the watch period | This document | CL7 |
| CL9 Ubuntu 26.04 LTS | This document, with the parts of the companion documents | CL8 |
| CIS mapping | [check_library_profiles.md](check_library_profiles.md), "The CIS task" | CL6, and CIS's written answer recorded by the owner (O5). It runs whenever both hold, before or after CL7 to CL9 |

### Shared interfaces and where they are first defined

| Interface | Defined in | Milestone |
| --- | --- | --- |
| `HelperSums`, `SumMatch`, the gate fields | CL0 "Interfaces" below | CL0 |
| `protocol::MILESTONE` and the argument functions of `crates/protocol/src/args.rs` | CL0 "Interfaces" | CL0 |
| `docs/check-library-answers.md` | CL0 task 1 | CL0 |
| The plan block, `SSHSIG` checking, `fix_approve`, `plan_show` and the helper's standard input | CL1 "Interfaces" | CL1 |
| Record version 2, every kind, field and reason of the slice | "Record", closed in CL1 | CL1 |
| The admin channel of the range | CL1 "Interfaces" | CL1 |
| The batch framing | "Batched reads" and `crates/protocol/src/batch.rs` | CL2 |
| `Library`, `Check`, `Context`, `Evaluation`, `PlanSpec`, `HealthSpec`, `Cover`, `counts_as_accepted` | CL2 "Interfaces" | CL2 |
| `range/machines.toml`, `range/plants.toml` | CL2 "Interfaces" | CL2 |
| Seawall's advisory form, `AdvisoryIndex`, the evaluators, `AdvisoriesConfig`, the fetcher | [check_library_advisories.md](check_library_advisories.md) | CL5 |
| The test clock `SEAWALL_TEST_NOW`, the `test-faults` feature, `release-check` | [check_library_profiles.md](check_library_profiles.md), CL6 | CL6 |
| The exceptions API, custom profile resolution, mapping files | [check_library_profiles.md](check_library_profiles.md) | CL6 |
| `SEAWALL_TEST_FAULT` | CL7 below, added to CL6's feature | CL7 |

### Questions that CL2 answers

`docs/check-library-answers.md` answers each with the run behind it, for both distributions. CL2 task 1 gets the answers by hand on the range's `default` machines, through the admin channel of CL1, with the commands that the facts will run, and records each command and its output. CL3's parser fixtures are copies of those outputs.

*   The command or file behind each new fact and step type, and each fact's output on the `default` machines.
*   Assumptions A2, A3, A4, A5, A8 and A13.
*   The normalised form of `auditctl -l` against `rules.d` for each audit ruleset, and the command that makes `auditd` reread `auditd.conf` (`systemctl kill --signal=SIGHUP auditd.service` is the candidate).
*   Which algorithms each OpenSSH version removes, and `systemd-sysctl`'s order with globs.
*   The values of [check_library_catalogue.md](check_library_catalogue.md) marked "[the CL2 default-machine run confirms it]".
*   The questions of [check_library_advisories.md](check_library_advisories.md) and [check_library_profiles.md](check_library_profiles.md).

### Questions that CL9 answers

*   The output of every fact on `ubuntu2604-default`, and every value of the catalogue that differs on Ubuntu 26.04.
*   Assumptions A1, A2, A5 and A8 to A12 again on Ubuntu 26.04. Ubuntu ships `sudo-rs` as `sudo` since 25.10, which bears on A8 (`cvtsudoers`) and A12, so the `sudoers` parser and `sudo_default_set` (`visudo`) are tested against it.
*   The 26.04 feed of [check_library_advisories.md](check_library_advisories.md) and the STIG and CIS benchmarks for 26.04, if published.

### CL0 Rust helper

**Pass when:** `crates/helper` builds `seawall-helper` with the first slice's 7 facts and 3 step types, its modes, arguments and exit codes. `refused_input.rs` and `binary.rs` pass every case of the old `helper/tests/refused_input.sh`. `helper-build --check` gives the bytes of `helper/SHA256SUMS` in two different folders. The aarch64 tests pass under `qemu-aarch64` in the `integration` job. On the range, with the amd64 binary that `range/up.sh` builds: `range/test-m1.sh` passes with only O1's change, M2's range test passes unchanged, and `seawall-range-test --case refused-forced` passes on both distributions. The answers of A6, A7 and A14 are recorded.

**Start check.** CL0 relies on these M2 deliverables: `crates/gateway/src/recover.rs`, `stop` and `resume`, `packaging/seawall-retest.service` and `.timer`, `seawall uninstall`, and M2's range test, which this plan calls `range/test-m2.sh` after M1's `range/test-m1.sh` [Assumption A14]. Task 1 lists each with the commit that merged it. If one is missing, CL0 waits. If M2's range test has another path, task 1 corrects the name in the three documents.

**Interfaces.**

*   `crates/protocol/src/sums.rs`: `pub enum Arch { X86_64, Aarch64 }`, `pub struct HelperSums { pub current: BTreeMap<Arch, [u8; 32]>, pub previous: BTreeMap<Arch, [u8; 32]> }`, `HelperSums::parse(current: &str, previous: &str) -> Result<HelperSums, SumsError>` (two-space lines `<64 hex>  seawall-helper-<x86_64 or aarch64>`, each architecture at most once per file, `previous` can be empty), and `HelperSums::matches(&self, hex: &str) -> SumMatch` with `SumMatch::Current(Arch)`, `Previous(Arch)` or `Unknown`. The helper never embeds the file, because its own hash is in it. The gateway and the executor embed it with `include_str!` in `crates/gateway/src/scope.rs` (`pub fn expected_helper_checksums() -> &'static HelperSums`), and the executor calls that function through the gateway library.
*   The gate: the gateway accepts `Current` for every operation and `Previous` for reads only, where `fix_plan` is refused with `helper_too_old`, and `scope check` lists the target as "previous helper". `Unknown` keeps the first slice's mismatch refusal. The executor accepts `Current` only. `helper/SHA256SUMS.previous` is empty until the first release (HS2), so `helper_too_old` cannot occur before it. Version 1 gate lines keep `outputs.expected` as one hex string, the line that matched or else the current line of the target's architecture. CL1's version 2 gate lines carry the object form of "Record".
*   `crates/protocol/src/args.rs`: `valid_account_name`, `valid_port`, `valid_package_name`, `valid_plan_id` and `valid_guard_delay`, moved from `crates/executor/src/main.rs` and `crates/gateway/src/read.rs`, and `Fact::check_arguments(&[&str]) -> Result<(), ArgError>`, which `read.rs` and the helper both call. `crates/protocol/src/tables.rs`: `ACCOUNTS`, `NEVER_LOCKED` and `LISTENING_VALUES`, moved from `crates/checks/src/lib.rs`.
*   **Linux-only code.** `crates/helper/src/lib.rs` holds the argument and plan parsing, portable. `inspect.rs`, `write.rs`, `fsops.rs` and `run.rs` are `#[cfg(target_os = "linux")]`. Off Linux, `main.rs` prints `seawall-helper: Linux only` to standard error and exits 64. `tests/refused_input.rs` runs everywhere. `tests/binary.rs` and `tests/dependencies.rs` start with `#![cfg(target_os = "linux")]`. `crates/range-test/src/main.rs` is the same: off Linux it prints `seawall-range-test: Linux only` and exits 64.
*   **macOS and A6.** If A6 holds, the `helper-build` step of `scripts/check.sh` runs the same everywhere. If it fails on macOS, the step runs `cargo check --locked -p helper --target x86_64-unknown-linux-musl` there, which compiles without linking, prints `helper-build: link checked on Linux only` and still passes. It is not a tool skip, so it does not block a push under AGENTS.md rule 9. The byte comparison then runs on Linux in `.github/workflows/ci.yml` and in the `integration` job. Task 1 settles A6, and AGENTS.md "Before you begin" says which branch holds.
*   **The aarch64 test.** `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` sets the same flags in `CARGO_ENCODED_RUSTFLAGS` and the same rustc wrapper as `helper-build`. It also sets `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64`. So the flags live in one place, and the build needs no `.cargo/config.toml`. The workflow installs `qemu-user` and `qemu-user-binfmt` (the binfmt entry lets `tests/binary.rs` start the aarch64 binary). `scripts/check-integration.sh` runs it after the light/heavy decision and before `range/up.sh`, and fails with `check-integration.sh: FAIL aarch64`.
*   **The range seed.** `range/up.sh` copies the helper binary into the cloud-init seed with `mcopy`, as it copies `user-data`, and sizes the seed at 16 MiB (`mkfs.vfat -C ... 16384`), because a static helper of a few MiB does not fit the 1024 KiB seed in base64.
*   **Gitleaks.** Parser fixtures carry only the fake secrets `seawall-fixture-secret-<n>`. `.gitleaks.toml` gets one allowlist for that regex under `crates/protocol/tests/fixtures/`. Tests that sign make their keys at run time from a fixed 32-byte seed array in the test code, and fixtures hold public keys and signatures only.

**Tasks.**

1.  **Answers document and start check.** Needs: M2, and the design task that commits the four designs with AGENTS.md line 3 and `llms.txt` before CL0. Files: `docs/check-library-answers.md` (Create: the start check, then A6 and A7 from a trial build on macOS and on the runner).
2.  **`crates/protocol` with the first slice's lists.** Needs: 1. Files: `Cargo.toml` (Modify: `members` adds `crates/protocol`), `Cargo.lock` (Modify), `crates/protocol/Cargo.toml` (Create: `sha2` only, `publish = false`), `crates/protocol/src/lib.rs` (Create: exit codes, `MILESTONE = 0`, plan id and guard delay forms), `crates/protocol/src/facts.rs` (Create: `enum Fact` with `name()`, `arguments()`, `value_form()`, `can_print()`, `max_output()`, `check_arguments()`, `FACTS`), `crates/protocol/src/steps.rs` (Create: `enum StepType` with `name()`, `words()`, `health()`, `object()`, `IMPLEMENTED_STEPS`), `crates/protocol/src/tables.rs`, `crates/protocol/src/args.rs`, `crates/protocol/src/sums.rs`, `crates/protocol/src/debver.rs` (Create, `valid_debian_version`, `split_debian_version`, `compare_debian_versions`, `weight`, `compare_part` copied from `crates/checks/src/lib.rs`, all `pub`), `crates/protocol/tests/args_tests.rs`, `crates/protocol/tests/sums_tests.rs`, `crates/protocol/tests/debver_tests.rs` (Create), `crates/protocol/README.md` (Create), `crates/README.md` (Modify: the crate), `deny.toml` (Modify: `[graph] targets` adds `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`). Nothing uses the crate yet, so every merge stays green.
3.  **Parsers of the first slice's facts.** Needs: 2. Files: `crates/protocol/src/parse/mod.rs`, `os_release.rs`, `sshd.rs`, `passwd_shadow.rs`, `dpkg_status.rs`, `ss.rs`, `nft.rs` (Create, each registered in `parse/mod.rs`, and `parse` in `lib.rs`), `crates/protocol/tests/parse_tests.rs` (Create), `crates/protocol/tests/fixtures/<module>/` (Create: outputs from both range images), `.gitleaks.toml` (Modify: the fixture allowlist), `scripts/tests/test_check_gitleaks.sh` (Modify: a key outside the allowed pattern in a fixture still fails).
4.  **`crates/checks`, gateway and executor use `crates/protocol`.** Needs: 2. **Atomic**: the moved functions and the deleted cross-copy tests must change in one merge, or two copies disagree. Files: `crates/checks/Cargo.toml`, `crates/checks/src/lib.rs` (Modify: `FACTS`, `STEP_TYPES`, `HEALTH_TYPES`, `ACCOUNTS`, `NEVER_LOCKED`, `LISTENING_VALUES` and Debian version order come from `crates/protocol`, the moved functions are deleted), `crates/checks/tests/format_tests.rs` (Modify: `one_list_matches_the_helper` and `one_list_matches_the_gateway` are deleted, `one_list_matches_the_design` follows MS1), `crates/gateway/Cargo.toml`, `crates/gateway/src/read.rs` (Modify: `FACTS` and `Fact::check_arguments` from `crates/protocol`, the per-fact checks deleted), `crates/executor/Cargo.toml`, `crates/executor/src/main.rs` (Modify: the `valid_*` functions deleted, the step forms from `crates/protocol`), `crates/gateway/tests/gateway_tests.rs` (Modify: the `ACCOUNTS` copy replaced by `protocol::tables::ACCOUNTS`), `crates/checks/README.md` (Modify: "the closed lists live in `crates/protocol`").
5.  **The Rust helper, read side.** Needs: 3. Files: `Cargo.toml` (Modify: `members` adds `crates/helper`, `[profile.helper]` inherits `release` with `panic = "abort"`, `lto = true`, `codegen-units = 1`, `strip = true`), `Cargo.lock`, `crates/helper/Cargo.toml` (Create: package `helper`, bin `seawall-helper`, dependencies `protocol`, `rustix` with the features `fs`, `process`, `system` and `std`, `sha2`), `crates/helper/src/lib.rs`, `main.rs`, `inspect.rs`, `fsops.rs`, `run.rs` (Create), `crates/helper/tests/refused_input.rs` (Create: the refused `inspect` cases), `crates/helper/tests/dependencies.rs` (Create), `crates/helper/README.md` (Create), `deny.toml` (no change unless `cargo deny` reports one), `docs/dependencies.md` (Modify: `rustix` and `sha2` in the helper). The shell helper stays in use.
6.  **The Rust helper, write side.** Needs: 5. Files: `crates/helper/src/write.rs` (Create: `apply`, `confirm`, `reverse` of the 3 step types), `crates/helper/tests/refused_input.rs` (Modify: the refused write cases), `crates/helper/tests/binary.rs` (Create).
7.  **`xtask`.** Needs: 6. Files: `Cargo.toml` (Modify: `members` adds `crates/xtask`), `Cargo.lock`, `crates/xtask/Cargo.toml` (Create: `sha2`, `publish = false`), `crates/xtask/src/main.rs` (Create: `helper-build [--target <triple>] [--check]`, `helper-test --target <triple>`), `crates/xtask/README.md` (Create), `rust-toolchain.toml` (Modify: `targets = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"]`), `helper/SHA256SUMS` (Create), `helper/SHA256SUMS.previous` (Create, no line), `crates/README.md` (Modify).
8.  **Switch to the Rust helper.** Needs: 4, 7. **Atomic**: five `include_bytes!` users of `helper/seawall-helper` and the range's install must switch in one merge. Files: `crates/gateway/src/scope.rs` (Modify: `expected_helper_checksums()`), `crates/gateway/src/main.rs`, `crates/gateway/src/health.rs`, `crates/gateway/src/read.rs` (Modify: callers), `crates/gateway/tests/support/ssh_server.rs`, `crates/gateway/tests/gateway_tests.rs` (Modify: the test server answers with the amd64 line), `crates/executor/src/main.rs`, `crates/executor/tests/executor_tests.rs` (Modify: current line only), `helper/seawall-helper`, `scripts/tests/test_helper_os_release.sh` (Delete), `helper/tests/refused_input.sh` (Modify: `--list` only, deleted with `range/test-m2.sh` in CL2 task 10), `scripts/check.sh` (Modify: the step `helper-tests` becomes `helper-build`, running `cargo run --locked -p xtask -- helper-build --check` with the macOS branch of A6, and shellcheck no longer lists `helper/seawall-helper`), `range/up.sh` (Modify: builds the amd64 helper unless `SEAWALL_RANGE_HELPER` names a binary, refuses a binary whose SHA-256 is not the amd64 line, copies it into a 16 MiB seed with `mcopy`), `range/provision.sh` (Modify: installs the binary from the seed), `range/test-m1.sh` (Modify: O1's change), `helper/README.md`, `helper/install.md` (Modify: the binary per architecture, "Rebuild and compare"), `AGENTS.md` (Modify: "Before you begin" adds the two musl targets and the A6 branch, the build step that named `helper/seawall-helper` names `helper-build`), `scripts/README.md` (Modify: the step), `docs/threat-model.md` (Modify: the Rust helper and its dependencies), `docs/designs/seawall.md` (Modify: "The helper" and "Closed lists" say that the helper is a Rust binary from CL0 and that the lists continue in this document), `range/README.md`, `crates/helper/README.md`, `crates/README.md`, `crates/executor/README.md`, `docs/agents.md`, `llms.txt` (Modify: the installed helper, the build of the range, the gate's reasons).
9.  **aarch64 tests in the integration job.** Needs: 8. **Gate.** Files: `.github/workflows/integration.yml` (Modify: installs `qemu-user` and `qemu-user-binfmt`), `scripts/check-integration.sh` (Modify: runs `helper-test` after the light/heavy decision, label `aarch64`), `scripts/tests/test_check_integration.sh` (Modify: the stub expects the `helper-test` call and the label).
10. **`seawall-range-test` with `refused-forced`.** Needs: 8. **Gate** (it changes `scripts/check-integration.sh`). Files: `Cargo.toml` (Modify: `members` adds `crates/range-test`), `Cargo.lock`, `crates/range-test/Cargo.toml` (Create: `protocol`, `russh` and `tokio` as the gateway uses them, `serde`, `toml`, `publish = false`. `ssh-key` and `serde_json` come with the case that first uses them: `russh::keys` re-exports `ssh-key`, and `refused-forced` writes no JSON), `crates/range-test/src/main.rs` (Create: `--run <run folder>`, `--case <name>`, the case `refused-forced`, which sends each refused case through the forced commands as `seawall-read` and `seawall-write` and checks exit 64), `crates/range-test/README.md` (Create), `scripts/check-integration.sh` (Modify: runs `cargo run --locked --release -p range-test -- --run <run> --case refused-forced` after `range/test-m1.sh` and `range/test-m2.sh`, label `range-test`), `scripts/tests/test_check_integration.sh` (Modify), `crates/README.md`, `llms.txt` (Modify: crate count).
11. **The milestone's evidence.** Needs: 9, 10. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 0` stays, as CL0 adds no design row), `docs/check-library-answers.md` (Modify: A6, A7, A14, the two-folder build, the range runs).
12. **Release workflow.** Needs: 8. **Gate**: a new workflow with `contents: write`, which the owner accepts. Files: `.github/workflows/release.yml` (Create: on a tag matching `v[0-9]+.[0-9]+.[0-9]+`, on `ubuntu-26.04`, rustup at the version and checksum that `integration.yml` pins, then `cargo run --locked -p xtask -- helper-build --check`, from CL6 `release-check --tag`, then `gh release create "$GITHUB_REF_NAME" --verify-tag` with both binaries, `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`, which is attached only when it is not empty, as GitHub refuses an empty asset. Before the build, the job fails unless the tagged commit is an ancestor of `origin/main`. The build runs in a job `build` with `contents: read` that uploads both binaries as an artifact. A job `publish` that runs no cargo checks them with `sha256sum -c` against `helper/SHA256SUMS` and runs `gh release create`. `permissions: contents: write` in that job only, actions pinned by commit sha, rule 20), `CONTRIBUTING.md` (Modify: how a release is made, with HS2's rotation task before the tag).

### CL1 Approver-signed plans and record version 2

**Pass when:** in `scripts/check.sh`, the signature tests with fixed vectors, the plan block tests, `lines_are_checked_under_their_own_version` and the mixed sample pass. On the range: the `signed-plans` case (an unsigned, an altered, an expired and a replayed plan are each refused on the target with their reason, and a signed one applies) and `refused-forced` pass, `range/test-m2.sh` passes with approvals signed by the range's test key, and `range/test-m1.sh` passes. `scripts/verify_chain.py` verifies the run's record, whose lines are version 2. A12 is recorded.

**Interfaces.**

*   **`fix_plan` answer**, added fields: `"block"` (the 9-line plan block of "Approver-signed plans", each line ending in a newline) and `"block_sha256"`.
*   **`plan_show`**, operators and approvers: `{"op":"plan_show","plan_id":"<id>"}` answers `{"ok":true,"plan_id":"<id>","target":"<name>","block":"<block>","block_sha256":"<hex>","card":{"check":"<id>","step":"<type>","words":["..."],"health":["..."],"worst_effect":"<text>"},"not_after":"<RFC 3339 UTC>"}`, or `{"ok":false,"error":"unknown_plan"}`.
*   **`fix_approve`** keeps the first slice's `plan_id`: `{"op":"fix_approve","plan_id":"<id>","signature":"<armored SSHSIG>"}`. A request without `signature` is refused with `signature_missing`. CL7 adds the list form of "Approving several plans".
*   **Gateway to executor**: the `apply` request gets `"block"` and `"signature"`, strings.
*   **Executor to helper**: `apply` writes to the helper's standard input the block's bytes, then the armored signature from `-----BEGIN SSH SIGNATURE-----` to `-----END SSH SIGNATURE-----` and a newline, at most 8192 bytes in all. The helper reads until end of input or 8193 bytes, and refuses more or a missing part with `plan_malformed`. `crates/gateway/src/read.rs` gets `run_command(session, command, stdin: Option<&[u8]>, timeout)`, used by the executor.
*   **Approver files**: the gateway gets the arguments `--approvers <file>` and `--approvers-revoked <file>`, both required. `packaging/seawall-gatewayd.service` passes `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked`. The range test passes the run folder's files.
*   **The admin channel of the range.** `seawall-range-test` changes and reads machine state through the QEMU guest agent, not SSH, so no SSH hardening of CL7 or CL8 cuts it off and no account or sudo rule appears on the machine. `range/up.sh` adds a `virtio-serial` port `org.qemu.guest_agent.0` with its socket at `<run folder>/<machine>.qga`, and cloud-init installs `qemu-guest-agent` from the apt snapshot [Assumption A15]. `crates/range-test/src/agent.rs` speaks the agent's JSON (`guest-exec`, `guest-exec-status`, `guest-file-open`, `guest-file-read`, `guest-file-write`, `guest-file-close`). The socket is on the range host only.

**Tasks.**

1.  **Record version 2.** Needs: CL0. **Atomic**: the Rust reader, the Python verifier and the samples must agree in one merge. Files: `crates/evidence/src/event.rs` (Modify: `VERSION = 2`, `MIN_VERSION = 1`, `Event.version`, every kind, state and reason of "Record", `Kind::exists_in(version)`, `Kind::allows(version, state)`), `crates/evidence/src/lib.rs` (Modify: the reader checks each line under its version), `crates/evidence/src/writer.rs` (Modify: writes `Event.version`, resumes a chain whose last line is version 1), `crates/evidence/tests/chain_tests.rs` (Modify: `lines_are_checked_under_their_own_version`, `event_version_round_trips`), `crates/evidence/tests/sample/v1/` (Create: the current sample, moved and frozen), `crates/evidence/tests/sample/mixed/` (Create: the v1 sample resumed with the version 2 writer, `EVIDENCE_BLESS` rewrites only its version 2 part), `crates/evidence/tests/sample/record/` and `last-fingerprint` (Delete, moved), `scripts/verify_chain.py` (Modify: a table per version), `scripts/tests/test_verify_chain.sh` (Modify: both samples), `docs/evidence-schema.md` (Modify: version 2 in full), `crates/evidence/README.md` (Modify: "each line is checked under its own version").
2.  **Plan block and signature checking.** Needs: CL0. Files: `crates/protocol/Cargo.toml` (Modify: `ed25519-dalek` at its newest release with default features off, BSD-3-Clause, already allowed. Release 3.0.0 is `no_std` and has no `std` feature), `Cargo.lock`, `crates/protocol/src/plan_block.rs`, `crates/protocol/src/sshsig.rs` (Create: `SSHSIG` and OpenSSH public key parsing, the signed message, `verify(block, signature, enrolled) -> Result<KeyId, SigError>`, `ssh-ed25519` and `sk-ssh-ed25519` with its flags and counter), `crates/protocol/src/parse/approvers.rs` (Create), `crates/protocol/src/facts.rs` (Modify: `approver_keys`), `crates/protocol/tests/sshsig_tests.rs`, `crates/protocol/tests/plan_block_tests.rs` (Create, vectors made with `ssh-keygen -Y sign` and committed as public keys and signatures), `docs/dependencies.md` (Modify: `ed25519-dalek`).
3.  **The helper checks signatures.** Needs: 2. Files: `crates/helper/Cargo.toml` (Modify: `ed25519-dalek` through `protocol`), `crates/helper/src/signature.rs` (Create: the checks of "Approver-signed plans" and the nonce store), `crates/helper/src/write.rs`, `crates/helper/src/inspect.rs` (Modify: `approver_keys`, signed `apply`), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs`, `crates/helper/tests/dependencies.rs` (Modify: each refusal reason), `helper/install.md` (Modify: the approvers file, enrollment, rotation, revocation). `crates/protocol/src/lib.rs` (Modify: `SIGNED_PLANS_REQUIRED = false`, so the helper checks a signature when one comes and still accepts an unsigned plan, and M2's range test stays green), `range/provision.sh` (Modify: writes `/etc/seawall-target/approvers`), `range/up.sh` (Modify: makes the test approver key without a passphrase in the run folder and writes the tool-side approvers file). No version is tagged between this task and task 4.
4.  **Gateway, executor and command line sign and send.** Needs: 1, 3. Files: `crates/protocol/src/lib.rs` (Modify: `SIGNED_PLANS_REQUIRED = true`, so an unsigned plan is refused with `signature_missing` from here on), `crates/gateway/src/approvers.rs` (Create: reads both files, verifies through `crates/protocol`), `crates/gateway/src/fix_flow.rs` (Modify: the block at `fix_plan`, `fix_approve` with a signature, the approval line's fields, block and signature to the executor), `crates/gateway/src/main.rs` (Modify: `--approvers`, `--approvers-revoked`, `plan_show`, the refusal reasons), `crates/gateway/src/read.rs` (Modify: `run_command` with standard input), `crates/gateway/src/lib.rs` (Modify: the module), `crates/gateway/tests/gateway_tests.rs` (Modify: each refusal, a signed approval, `plan_show`), `crates/executor/src/main.rs`, `crates/executor/tests/executor_tests.rs` (Modify: `apply` with block and signature on standard input), `crates/cli/Cargo.toml` (Modify: depends on `protocol`, `ssh-key` with its `encryption` feature, `rpassword` for the passphrase without echo, Apache-2.0), `Cargo.lock`, `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `key create`, `key show`, `fix approve [--key <file>] [--signer ssh-keygen] [--signatures <folder>] <plan>`, `fix export <plan> --out <folder>`, the fix card from the block), `packaging/approvers`, `packaging/approvers-revoked` (Create: empty files with a header comment), `packaging/seawall-gatewayd.service` (Modify: the two arguments), `scripts/tests/test_packaging.sh` (Modify: the files and arguments), `range/test-m2.sh` (Modify: signs with `--key <run folder>/approver_ed25519`), `crates/gateway/README.md`, `crates/executor/README.md`, `crates/cli/README.md` (Modify: the forms), `docs/install.md` (Modify: `seawall key create`, the tool-side files), `docs/agents.md` (Modify: signing, `plan_show`, the refusals), `docs/dependencies.md` (Modify: the `encryption` feature of `ssh-key`, `rpassword`).
5.  **Scope check reads the approver keys.** Needs: 4. Files: `crates/gateway/src/scope.rs` (Modify: `scope check` reads `approver_keys` and reports missing and revoked keys), `crates/gateway/tests/gateway_tests.rs` (Modify), `docs/agents.md` (Modify: the `scope check` output).
6.  **Admin channel and the `signed-plans` case.** Needs: 4. **Gate** (`scripts/check-integration.sh`). Files: `range/up.sh` (Modify: the guest agent port), `range/provision.sh` (Modify: installs `qemu-guest-agent`), `range/README.md` (Modify: the admin channel), `crates/range-test/src/agent.rs` (Create), `crates/range-test/src/main.rs` (Modify: `signed-plans`), `scripts/check-integration.sh` (Modify: runs `--case signed-plans`), `scripts/tests/test_check_integration.sh` (Modify).
7.  **Threat model and contract.** Needs: 4. Files: `docs/threat-model.md` (Modify: the rows of "Threat model"), `docs/designs/seawall.md` (Modify: the contract changes of "Approver-signed plans").
8.  **The milestone's evidence.** Needs: 5, 6, 7. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 1`), `docs/check-library-answers.md` (Modify: A12, the range runs).

### CL2 Check format, batched reads, built-in profiles and the range test in Rust

**Pass when:** `docs/check-library-answers.md` answers each question of "Questions that CL2 answers". The four first-slice checks are entries of `ssh.toml`, `accounts.toml`, `firewall.toml` and `packages.toml` with their ids and give the same states. Every case of `range/test-m1.sh` and `range/test-m2.sh` passes in `seawall-range-test`, and the two shell files are gone. The range starts six machines, `default-expected` passes for the four checks, and the `integration` job's time is recorded (RT1). The case `one-sudo` passes: a run of one target adds one `sudo` entry to its authentication log. `seawall check` prints a `corr` at once and exits with the run's exit code.

**Interfaces.**

*   **`crates/checks`** replaces `load`, `parse`, `CheckFile::state`, `CheckFile::plan`, `Plan` and `HealthCheck` with:
    *   `Library::built_in() -> Result<Library, FormatError>`, the area files embedded by `crates/checks/build.rs`. `Library::parse_area(name, text)` for tests. `Library::profile(name) -> Option<Vec<&Check>>` for `baseline` and `strict`. `Library::check(id) -> Option<&Check>`.
    *   `Check::needed_reads() -> Vec<ReadKey>`. A `ReadKey` is a `protocol::Fact` and its argument words.
    *   `Check::evaluate(&Context) -> Evaluation`. `Context` has `distribution: Option<&str>`, `reads: &BTreeMap<ReadKey, ReadOutcome>` and `requirements: &BTreeMap<String, RequirementState>`. CL5 adds `advisories: Option<&AdvisoryIndex>` in its own task, with `crates/checks/src/lib.rs` in its file list. `ReadOutcome` is `Complete(String)`, `Partial { value: String, reason: String }` or `Failed { reason: String, detail: String }`. `RequirementState` is `Accepted` or `NotAccepted { state: State, reason: Option<String> }`.
    *   `Evaluation` has `state` (`Clean`, `Finding`, `CheckFailed`, `NotChecked` or `Skipped` for another distribution), `reason: Option<String>`, `reads: Vec<ReadKey>` and `items: Vec<FindingItem>`. A `FindingItem` has `key: String` (the account, path, port, package or unit) and `fields: Vec<String>`.
    *   `Check::plan(&FindingItem, &PlanInputs) -> Result<PlanSpec, NoPlan>`. `PlanInputs` has the plan-time `listening_ports` value. `PlanSpec` has `step: StepType`, `words: Vec<String>`, `health: Vec<HealthSpec>`, `expected_closed_ports` and `expected_stopped_units`. `NoPlan` is `HumanOnly`, `NotYetAvailable` or `ArgumentRefused`.
    *   `HealthSpec` is `SshReconnect`, `TcpConnect { port: u16 }` in CL2, and from CL7 also `PortsUnchanged { ports: Vec<u16> }`, `UnitsUnchanged { units: Vec<String> }` and `FactValue { read: ReadKey, expected: String }`. `Check::plan` builds it from `StepType::health()`, which names the kinds, and the item: the port of a `firewall_restrict_port` item, the expected ports and units of the plan, the read and clean value of the check for `fact_value`.
    *   `CheckLine` is the view of a stored `check` line: `check`, `state`, `reason`, `items` and `requirement`. `Covers` maps a check id to a `Cover` (`all: bool`, `items: BTreeSet<String>`). `counts_as_accepted(line: &CheckLine, target_state: &BTreeMap<String, CheckLine>, covers: &Covers) -> bool` is the rule of "Exit codes". The gateway calls it at answer time, so a cover that expires or is removed counts from the next answer. Until CL6, every caller passes `Covers::default()`, which covers nothing.
*   **The range formats** are those of "Range formats": the widened grammar of `range/machines.toml`, the six machines in `range/scope.toml`, the roles, `range/plants.toml` with its `values`, and the arguments of `up.sh`.

**Tasks.**

1.  **The answers of CL2.** Needs: CL1. Files: `docs/check-library-answers.md` (Modify).
2.  **Batched reads in the helper.** Needs: CL1. Files: `crates/protocol/src/batch.rs` (Create: the batch input and the header framing), `crates/protocol/src/lib.rs` (Modify: the module), `crates/protocol/src/facts.rs` (Modify: `max_output()` values), `crates/protocol/tests/batch_tests.rs` (Create), `crates/helper/src/inspect.rs` (Modify: `inspect batch`), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: oversize batch, bad line, deadline), `helper/install.md` (Modify: `inspect batch` is covered by the existing `inspect *` rule), `docs/designs/seawall.md` (Modify: "the gateway reads a target with one `inspect batch` call").
3.  **Batched reads in the gateway.** Needs: 2. Files: `crates/gateway/src/read.rs` (Modify: one connection per target, `inspect batch`, the output limits, multi-line forms, the channel timeouts), `crates/gateway/tests/support/ssh_server.rs` (Modify: answers a batch), `crates/gateway/tests/gateway_tests.rs` (Modify: the batch, limits, deadline), `crates/gateway/README.md` (Modify: "reads are batched").
4.  **The configuration loader moves.** Needs: CL1. Files: `crates/gateway/src/config.rs` (Create: the loader moved out of `fix_flow.rs`, unchanged, plus `check_deadline_seconds` with its default, so `packaging/config.toml` does not change), `crates/gateway/src/fix_flow.rs`, `crates/gateway/src/lib.rs` (Modify), `crates/gateway/tests/gateway_tests.rs` (Modify: the key's range and default).
5.  **The check format and the library API.** Needs: CL1. Files: `crates/checks/build.rs`, `crates/checks/src/format.rs`, `crates/checks/src/compare.rs`, `crates/checks/src/library.rs` (Create, `library.rs` holding the interfaces above, registered in `crates/checks/src/lib.rs`), `crates/checks/src/lib.rs` (Modify: re-exports, the old API kept for task 6), `crates/checks/tests/format_tests.rs` (Modify: the new format's refusals), `crates/checks/tests/library_tests.rs` (Modify: every comparison, `requires`, `counts_as_accepted`). The old API still serves the gateway.
6.  **The four checks move to area files.** Needs: 3, 4, 5. **Atomic**: the check files, the old API and the gateway's callers change together. Files: `checks-library/ssh.toml`, `accounts.toml`, `firewall.toml`, `packages.toml` (Create), `checks-library/ssh-password-login.toml`, `default-account-unlocked.toml`, `management-port-public.toml`, `package-below-fixed.toml` (Delete), `crates/checks/src/lib.rs` (Modify: the old API deleted), `crates/gateway/src/check_flow.rs` (Modify: `Library::built_in()`, `requires`, distributions, the evidence rule), `crates/gateway/src/fix_flow.rs` (Modify: `Check::plan` and `PlanSpec`), `crates/gateway/src/health.rs`, `crates/gateway/src/main.rs` (Modify: `HealthSpec`), `crates/gateway/tests/gateway_tests.rs` (Modify: `requirement_not_met`, no line for another distribution, an M2 fix through `PlanSpec`), `checks-library/README.md` (Modify: the area file format).
7.  **Runs, profiles and status.** Needs: 6. Files: `crates/gateway/src/check_flow.rs` (Modify: runs with `corr`, `run` and `read` lines, the deadline, `stopped` runs, profiles), `crates/gateway/src/scope.rs` (Modify: the `profile` key), `crates/gateway/src/main.rs` (Modify: `check` answers with `corr`, `status` with `corr`, `results` and `target`, `stop` during a run), `crates/gateway/tests/gateway_tests.rs` (Modify: `status` of a run, the exit rule, a stop during a run), `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `check [--target <name>] [--profile <name>]` follows the run, `status [--run <corr>] [--results --target <name>]`), `crates/cli/README.md`, `docs/agents.md` (Modify: runs, `status` of a run, profiles).
8.  **Plants and `seawall-library`.** Needs: 6. Files: `Cargo.toml` (Modify: `members` adds `crates/library-tool`), `Cargo.lock`, `crates/library-tool/Cargo.toml` (Create: binary `seawall-library`, `checks`, `protocol`, `toml`, `serde`, `publish = false`), `crates/library-tool/src/main.rs` (Create: `plants <machine> [<variant>]`), `crates/library-tool/tests/plants_tests.rs` (Create: compares committed outputs, `SEAWALL_BLESS=1` rewrites them), `crates/library-tool/README.md` (Create), `crates/checks/src/plants.rs` (Create: the loader of `range/plants.toml`), `crates/checks/tests/plant_tests.rs` (Create), `range/plants.toml` (Create: the four checks and the `dpkg-unreadable` variant, whose `move_aside` of `/var/lib/dpkg/status` makes the package check `check_failed`), `crates/README.md`, `llms.txt` (Modify: crate count).
9.  **Six machines and roles.** Needs: 8. Files: `range/machines.toml` (Modify: the schema above, `debian-default` on 2205 and `ubuntu-default` on 2206), `range/scope.toml` (Modify: six targets, `profile = "strict"`), `range/up.sh` (Modify: the grammar, roles, plant scripts, `--variant`, `--variant-end`, `--distribution`, `second_disk`, `boot_kernel`), `range/down.sh` (Modify: variants), `range/provision.sh` (Modify: runs the plant script, the `default` role's steps), `range/README.md` (Modify).
10. **The range test in Rust.** Needs: 7, 9. **Atomic and gate**: the shell tests and `scripts/check-integration.sh` change in one merge. Files: `crates/range-test/src/main.rs` (Modify: the ported cases, `default-expected`, `one-sudo`, `--distribution`, `--bless-expected`), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Create), `range/test-m1.sh`, `range/test-m2.sh` (Delete, ported), `helper/tests/refused_input.sh` (Delete: its only reader was `range/test-m2.sh`), `scripts/check-integration.sh` (Modify: runs `range/up.sh`, `seawall-range-test` and `range/down.sh`, and on a failure prints the last 50 lines of each console log, variants included), `.github/workflows/integration.yml` (Modify: `timeout-minutes: 90`, six machines in the header comment), `scripts/tests/test_check_integration.sh` (Modify), `AGENTS.md` (Modify: "The integration check" names `seawall-range-test`).
11. **Documents.** Needs: 10. Files: `CONTRIBUTING.md` (Modify: how to add a check, with its catalogue row, plant and expected value), `README.md` (Modify: the areas), `crates/range-test/README.md` (Modify: the cases).
12. **The milestone's evidence.** Needs: 11. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 2`), `docs/check-library-answers.md` (Modify: the range time, RT1).

### CL3 Configuration checks

**Pass when,** on the range: `detect` passes for every check of the catalogue whose detection is CL3. `default-expected` passes for them. `time` passes. At most 5% of checks carry `not_on_range`. The drift job has run once. The record sizes and the `status` time on a record of 1 GiB are in the answers document, with the range time (RT1).

**Interfaces.** The facts of the core document's Facts table marked CL3, with the forms that [check_library_catalogue.md](check_library_catalogue.md), "What the catalogue adds", gives. The comparison `duplicate_field`. Every `fix` key of every check is written in CL3, the staged ones included: `Check::plan` returns `NotYetAvailable` until the step type is in `IMPLEMENTED_STEPS`, so CL7 and CL8 change no area file for their step types. The `report` operation: `{"op":"report","target":<name or absent>}` answers `{"ok":true,"targets":[{"target":<name>,"profile":<name>,"by_area":{<area>:{"clean":n,"finding":n,"check_failed":n,"not_checked":n}},"by_exposure":{...},"findings":[{"check":<id>,"rank":n,"items":n}]}],"exit":<0 or 1>}`, findings sorted by rank, for operators and approvers. `retest = "always"`: the re-test timer's run includes those checks on every target.

**Tasks.** Facts first, in the catalogue's order, then one task per area in the same order. An area task needs only its facts.

1.  **Step types and tables declared.** Needs: CL2. Files: `crates/protocol/src/steps.rs` (Modify: every step type of "Step types", `IMPLEMENTED_STEPS` unchanged), `crates/protocol/src/tables.rs` (Modify: every table, holding exactly the names of the catalogue's Fix column, each entry with its worst effect as a doc comment), `crates/protocol/tests/tables_tests.rs` (Create: every table entry has a catalogue row and every row's key an entry, read from `docs/designs/check_library_catalogue.md`).
2.  **`detect`, `time` and `report`.** Needs: CL2. Files: `crates/range-test/src/main.rs` (Modify: `detect`, which runs every check of `range/plants.toml` on the planted and clean machines, and `time`), `crates/gateway/src/main.rs` (Modify: `report`), `crates/gateway/tests/gateway_tests.rs` (Modify: `report` by area and exposure, the exit), `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `report [--target <name>]`), `docs/agents.md`, `README.md` (Modify: `report`).
3.  **`retest = "always"`.** Needs: CL2. Files: `crates/gateway/src/check_flow.rs` (Modify), `crates/gateway/tests/gateway_tests.rs` (Modify: an `always` check is in every re-test run, a `findings` check only with a closed finding).
4.  **Facts: SSH.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `sshd_option`, `sshd_match_keywords`), `crates/protocol/src/parse/sshd.rs` (Modify, from CL0), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/sshd/` (Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
5.  **Area `ssh`.** Needs: 4, 2. Files: `checks-library/ssh.toml` (Modify: the rows of the catalogue's `ssh` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
6.  **Facts: network and firewall.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `listening_ports`, `firewall_input`, `seawall_tables`), `crates/protocol/src/parse/ss.rs`, `crates/protocol/src/parse/nft.rs` (Modify, from CL0), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/ss/`, `crates/protocol/tests/fixtures/nft/` (Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
7.  **Area `firewall`.** Needs: 6, 2. Files: `checks-library/firewall.toml` (Modify: the rows of the catalogue's `firewall` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify), `crates/checks/src/tables.rs` (Create: `management_ports`, `expected_listeners`, `supported_releases`).
8.  **Facts: accounts.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `accounts`, `groups`, `shells`, `root_path`, `shell_settings`), `crates/protocol/src/parse/shell_settings.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/src/parse/passwd_shadow.rs` (Modify, from CL0), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/shell_settings/`, `crates/protocol/tests/fixtures/passwd_shadow/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges), `crates/checks/src/compare.rs` (Modify: `duplicate_field`), `crates/checks/tests/library_tests.rs` (Modify).
9.  **Area `accounts`.** Needs: 8, 2. Files: `checks-library/accounts.toml` (Modify: the rows of the catalogue's `accounts` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
10.  **Facts: units.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `unit`, `active_units`), `crates/protocol/src/parse/systemd_show.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/systemd_show/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
11.  **Area `services`.** Needs: 10, 2. Files: `checks-library/services.toml` (Create: the rows of the catalogue's `services` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify), `range/up.sh` (Modify: the plant packages come from the apt snapshot).
12.  **Facts: sudo.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `sudo_defaults`, `sudo_rules`), `crates/protocol/src/parse/sudoers.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/sudoers/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
13.  **Area `sudo`.** Needs: 12, 2. Files: `checks-library/sudo.toml` (Create: the rows of the catalogue's `sudo` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
14.  **Facts: PAM and configuration files.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `pam_stack`, `config_value`, `limits`), `crates/protocol/src/parse/pam.rs`, `crates/protocol/src/parse/config.rs`, `crates/protocol/src/parse/limits.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/pam/`, `crates/protocol/tests/fixtures/config/`, `crates/protocol/tests/fixtures/limits/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
15.  **Area `pam`.** Needs: 14, 2. Files: `checks-library/pam.toml` (Create: the rows of the catalogue's `pam` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
16.  **Facts: kernel settings.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `sysctl`, `sysctl_persisted`, `kernel_release`, `kernel_cmdline`), `crates/protocol/src/parse/sysctl_d.rs`, `crates/protocol/src/parse/cmdline.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/sysctl_d/`, `crates/protocol/tests/fixtures/cmdline/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
17.  **Area `sysctl`.** Needs: 16, 2. Files: `checks-library/sysctl.toml` (Create: the rows of the catalogue's `sysctl` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
18.  **Facts: modules.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `kmod`), `crates/protocol/src/parse/modprobe_d.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/modprobe_d/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
19.  **Area `kmod`.** Needs: 18, 2. Files: `checks-library/kmod.toml` (Create: the rows of the catalogue's `kmod` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
20.  **Facts: file metadata.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `file_meta`, `glob_meta`, no parser: the helper prints `lstat` itself), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each table key), `crates/helper/tests/binary.rs` (Modify: a symbolic link is printed as a link and not followed).
21.  **Area `files`.** Needs: 20, 2. Files: `checks-library/files.toml` (Create: the rows of the catalogue's `files` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
22.  **Facts: boot.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `grub_password`, `banner`, `apparmor`, `apt_setting`), `crates/protocol/src/parse/grub.rs`, `crates/protocol/src/parse/banner.rs`, `crates/protocol/src/parse/apparmor.rs`, `crates/protocol/src/parse/apt_config.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/grub/`, `crates/protocol/tests/fixtures/banner/`, `crates/protocol/tests/fixtures/apparmor/`, `crates/protocol/tests/fixtures/apt_config/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
23.  **Area `boot`.** Needs: 22, 14, 2. Files: `checks-library/boot.toml` (Create: the rows of the catalogue's `boot` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
24.  **Facts: time.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `time_sync`), `crates/protocol/src/parse/timedatectl.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/timedatectl/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
25.  **Area `time`.** Needs: 24, 14, 10, 2. Files: `checks-library/time.toml` (Create: the rows of the catalogue's `time` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
26.  **Area `logging`.** Needs: 14, 10, 2. Files: `checks-library/logging.toml` (Create: the rows of the catalogue's `logging` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
27.  **Facts: audit.** Needs: 1. Files: `crates/protocol/src/facts.rs` (Modify: `audit_status`, `audit_ruleset`, `audit_ruleset_persisted`), `crates/protocol/src/parse/audit_rules.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/audit_rules/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
28.  **Area `audit`.** Needs: 27, 14, 10, 2. Files: `checks-library/audit.toml` (Create: the rows of the catalogue's `audit` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
29.  **Area `cron`.** Needs: 20, 10, 2. Files: `checks-library/cron.toml` (Create: the rows of the catalogue's `cron` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
30.  **Facts: mounts.** Needs: 1, 10. Files: `crates/protocol/src/facts.rs` (Modify: `mount`, `mount_persisted`), `crates/protocol/src/parse/findmnt.rs` (Create, registered in `crates/protocol/src/parse/mod.rs`), `crates/protocol/src/parse/systemd_show.rs` (Modify, from task 10), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/protocol/tests/fixtures/findmnt/`, `crates/protocol/tests/fixtures/systemd_show/` (Create or Modify: outputs recorded by CL2 task 1), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify: each argument form at its edges).
31.  **Area `mounts`.** Needs: 30, 2. Files: `checks-library/mounts.toml` (Create: the rows of the catalogue's `mounts` area whose detection is CL3), `range/plants.toml` (Modify: their plants and values), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify), `range/up.sh` (Modify: `second_disk` for the separate-partition clean values).
32. **The drift job.** Needs: 5. Files: `.github/workflows/drift.yml` (Create: weekly, `range/up.sh --drift`, `default-expected` against the daily image, an issue on failure, as "Keeping checks true to the distribution" gives it, not a gate), `range/machines.toml` (Modify: the `drift` tables), `range/up.sh` (Modify: `--drift`), `CONTRIBUTING.md` (Modify: "one scheduled job, drift, and how to re-enable it", which CL5 changes to two).
33. **Record sizes.** Needs: 31. Files: `crates/library-tool/src/main.rs` (Modify: `record-sample --bytes <n> --out <folder>`, a chained version 2 record of synthetic runs written with `crates/evidence`), `crates/library-tool/README.md` (Modify), `docs/check-library-answers.md` (Modify: the sizes of a `strict` run and the `status` time on 1 GiB).
34. **Documents.** Needs: 31. Files: `docs/threat-model.md` (Modify: the gateway row's new facts), `docs/evidence-schema.md` (Modify: check line results per fact), `checks-library/README.md` (Modify: the 15 area files).
35. **The milestone's evidence.** Needs: 32, 33, 34. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 3`), `docs/check-library-answers.md` (Modify: the range time, RT1).

### CL4 Scans

**Pass when,** on the range, the `scan` case passes on both distributions with `complete` on a machine with 200000 planted files, and the checks of the catalogue whose detection is CL4 pass `detect` and `default-expected`. A10 and A11 are recorded with the range time.

**Interfaces.** The scan classes of "The scan" and of the catalogue's "What the catalogue adds". The evaluator `audit_privileged` in `crates/checks/src/evaluators.rs`: `fn audit_privileged(ctx: &Context) -> Evaluation`, with `needed_reads` `scan` and `audit_ruleset_persisted privileged`, items keyed by path. The scope file's `scan_exclude`: 0 to 16 absolute paths per target, passed as the `scan` argument.

**Tasks.**

1.  **The scan in the helper.** Needs: CL3. Files: `crates/protocol/src/parse/dpkg_info.rs` (Create), `crates/protocol/src/facts.rs` (Modify: `scan` and its argument), `crates/protocol/tests/parse_tests.rs` (Modify), `crates/helper/src/scan.rs` (Create: the walk, the classes, the limits, `setpriority` and `ioprio_set`), `crates/helper/src/inspect.rs` (Modify), `crates/helper/tests/binary.rs` (Modify: a scan of a temporary tree with each class, the output limit, the deadline).
2.  **Scan states and exclusions in the gateway.** Needs: 1. Files: `crates/gateway/src/scope.rs` (Modify: `scan_exclude`), `crates/gateway/src/check_flow.rs` (Modify: the scan states), `crates/gateway/tests/gateway_tests.rs` (Modify: incomplete scans, `owner_lookup_failed`), `docs/install.md` (Modify: `scan_exclude`), `docs/evidence-schema.md` (Modify: scan results).
3.  **The `audit_privileged` evaluator.** Needs: 1. Files: `crates/checks/src/evaluators.rs` (Create), `crates/checks/src/library.rs` (Modify: the `evaluator` key and its closed list), `crates/checks/tests/library_tests.rs` (Modify).
4.  **Area `scans` and the scan rows of `files` and `audit`.** Needs: 2, 3. Files: `checks-library/scans.toml` (Create), `checks-library/files.toml`, `checks-library/audit.toml` (Modify), `range/plants.toml` (Modify: `create_files`, setuid, world-writable, sticky, unowned, `DynamicUser` and home-file plants), `checks-library/expected/debian-13.toml`, `checks-library/expected/ubuntu-24.04.toml` (Modify).
5.  **The `scan` case.** Needs: 4. Files: `crates/range-test/src/main.rs` (Modify: `scan` with 200000 files), `crates/range-test/README.md` (Modify).
6.  **The milestone's evidence.** Needs: 5. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 4`), `docs/check-library-answers.md` (Modify: A10, A11, the I/O load, the range time).

### CL7 Reversible fixes, part 1, and the guard on every step

**Pass when,** on the range: `fix-<step type>` passes for `sshd_set`, `sysctl_set`, `config_set` in drop-in and line mode, `sudo_default_set`, `file_restrict`, `glob_restrict`, `kmod_disable`, `account_lock`, `ssh_disable_password_login` and `firewall_restrict_port`, each with a forced failure of each of its health types. `guard-reboot` passes for `sysctl_set`. `two-keys` and `group-run` pass. The case `allow-file` passes: with `/etc/seawall-target/allow` listing one setting id, the helper refuses another with `not_allowed_here`, and an invalid allow file refuses every apply. The case `restart-queued` passes: plans that wait in a group when the gateway restarts get `not_started` lines. A1 is recorded with the range time.

**Interfaces.** `SEAWALL_TEST_FAULT=<health type>` makes that health type fail, only in a gateway built with the `test-faults` feature of CL6, and `release-check` adds it to the names it refuses. The `placed` line's `outputs.files` lists every file a step wrote, and `seawall uninstall` lists them from the record. The `fix_approve` list form and the selectors of "Approving several plans".

**Tasks.**

1.  **Health types.** Needs: CL6. Files: `crates/protocol/src/steps.rs` (Modify: `health()` kinds), `crates/checks/src/library.rs` (Modify: the CL7 `HealthSpec` variants), `crates/gateway/src/health.rs` (Modify: `ports_unchanged`, `units_unchanged`, `fact_value`, the fault hook), `crates/gateway/tests/gateway_tests.rs` (Modify: each type's pass, fail and timeout), `crates/xtask/src/main.rs` (Modify: `release-check` refuses `SEAWALL_TEST_FAULT`).
2.  **The guard on every step.** Needs: CL6. Files: `crates/helper/src/write.rs` (Modify: every `apply` takes a guard delay and starts the reverse timer, `reverse --boot`), `crates/helper/tests/binary.rs` (Modify), `helper/seawall-guard.service` (Create), `helper/install.md` (Modify: the unit), `range/provision.sh` (Modify: installs the unit), `crates/gateway/src/fix_flow.rs` (Modify: `confirm` for every step), `crates/gateway/tests/gateway_tests.rs` (Modify).
3.  **The allow file.** Needs: 2. Files: `crates/protocol/src/allow.rs` (Create: the grammar), `crates/protocol/src/lib.rs` (Modify: the module), `crates/protocol/tests/allow_tests.rs` (Create), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs` (Modify), `helper/install.md` (Modify: the allow file), `crates/range-test/src/main.rs` (Modify: `allow-file`).
4.  **Step `sshd_set`.** Needs: 2. Files: `crates/protocol/src/steps.rs` (Modify: `sshd_set` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-sshd_set` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes), `crates/range-test/src/main.rs` also gets `guard-reboot`.
5.  **Step `sysctl_set`.** Needs: 2. Files: `crates/protocol/src/steps.rs` (Modify: `sysctl_set` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-sysctl_set` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
6.  **Step `config_set`.** Needs: 2. Files: `crates/protocol/src/steps.rs` (Modify: `config_set` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-config_set` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes), the line-mode object rule.
7.  **Step `sudo_default_set`.** Needs: 2. Files: `crates/protocol/src/steps.rs` (Modify: `sudo_default_set` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-sudo_default_set` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
8.  **Step `file_restrict`.** Needs: 2. Files: `crates/protocol/src/steps.rs` (Modify: `file_restrict` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-file_restrict` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
9.  **Step `glob_restrict`.** Needs: 8. Files: `crates/protocol/src/steps.rs` (Modify: `glob_restrict` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-glob_restrict` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
10.  **Step `kmod_disable`.** Needs: 2. Files: `crates/protocol/src/steps.rs` (Modify: `kmod_disable` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-kmod_disable` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
11. **Group approval and selectors.** Needs: CL6. Files: `crates/gateway/src/fix_flow.rs` (Modify: `select`, `plans`, the group run, `not_started`, `stop` between plans, selectors that skip excepted items), `crates/gateway/src/main.rs` (Modify: the request forms), `crates/gateway/tests/gateway_tests.rs` (Modify: selectors with no match, a group with a refusal, an expiry and a health failure, two targets in one list refused), `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `fix plan --target <name> (--area <area> | --check <id> | --all)`, `fix approve` of several plans with one passphrase prompt, following the group), `docs/agents.md` (Modify: group approval), `crates/range-test/src/main.rs` (Modify: `two-keys`, `group-run`).
12. **Queued plans after a restart.** Needs: 11. Files: `crates/gateway/src/recover.rs` (Modify: approved plans that never started get `not_started` with `run_stopped` at start), `crates/gateway/tests/gateway_tests.rs` (Modify), `crates/range-test/src/main.rs` (Modify: `restart-queued`).
13. **Placed files and uninstall.** Needs: 4. Files: `crates/gateway/src/fix_flow.rs` (Modify: `outputs.files` on `placed` lines), `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `uninstall` lists the files from the record), `docs/evidence-schema.md` (Modify: `outputs.files`, `not_started` in use).
14. **Documents.** Needs: 4 to 13. Files: `docs/threat-model.md` (Modify: the worst effect per table entry of the CL7 step types).
15. **The milestone's evidence.** Needs: 14. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 7`), `docs/check-library-answers.md` (Modify: A1, the range time).

### CL8 Reversible fixes, part 2, firewall persistence and the watch period

**Pass when,** on the range: `fix-<step type>` passes for `service_disable`, `service_enable`, `audit_rules_add`, `account_lock_empty`, `account_nologin`, `logfile_restrict`, `firewall_default_drop` and `mount_option_add` if CL2 confirmed A2. `guard-reboot` passes for `firewall_default_drop`. `symlink-swap`, `delayed`, `watch` and `firewall-persist` pass. `firewall-persist`: a confirmed firewall fix holds after a reboot, a reload and a restart of `nftables.service`, and after its reverse the table is absent from the running ruleset and after the next reboot. The helper refuses a unit outside `units_disable`, an account with a password for `account_lock_empty`, an account at or above `UID_MIN` for `account_nologin`, and `wtmp` or a path with two links for `logfile_restrict`. The STIG coverage target is met, or the owner has recorded, for each lowered target, the fixes that cannot be made safe and why (A1). The CIS targets count only once CIS's answer is recorded (O5). O4's outside review has reported, in `docs/security-review.md`. The exact counts by class are recorded. A9 is recorded with the range time.

**Interfaces.** The watch period of "Watch period". `SEAWALL_TEST_WATCH_INTERVAL_SECONDS`, only under `test-faults`, shortens the 15-minute interval so the `watch` case runs in about 5 minutes, and `release-check` refuses it. `docs/security-review.md` records O4: the reviewer, the date, the commit reviewed, each finding with the reviewer's severity, and the map from that scale to P0 (critical), P1 (high), P2 (medium) and P3 (low). `release-check --tag` refuses a release whose `IMPLEMENTED_STEPS` holds a CL7 or CL8 step type while `docs/security-review.md` lists an open P0 or P1 finding.

**Tasks.**

1.  **Step `service_disable`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `service_disable` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-service_disable` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes), `crates/checks/src/library.rs` (Modify: expected stopped units and closed ports).
2.  **Step `service_enable`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `service_enable` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-service_enable` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
3.  **Step `audit_rules_add`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `audit_rules_add` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-audit_rules_add` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
4.  **Step `account_lock_empty`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `account_lock_empty` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-account_lock_empty` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
5.  **Step `account_nologin`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `account_nologin` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-account_nologin` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
6.  **Step `logfile_restrict`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `logfile_restrict` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-logfile_restrict` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes).
7.  **Step `firewall_default_drop`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `firewall_default_drop` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-firewall_default_drop` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes), `helper/seawall-firewall.service` (Create), `range/provision.sh` (Modify: installs the unit), `crates/range-test/src/main.rs` also gets `firewall-persist` and `guard-reboot`.
8.  **`firewall_restrict_port` writes its file.** Needs: 7. Files: `crates/helper/src/write.rs`, `crates/helper/tests/binary.rs` (Modify).
9.  **Step `mount_option_add`.** Needs: CL7. Files: `crates/protocol/src/steps.rs` (Modify: `mount_option_add` in `IMPLEMENTED_STEPS`), `crates/helper/src/write.rs` (Modify), `crates/helper/tests/refused_input.rs`, `crates/helper/tests/binary.rs` (Modify: its refusals, apply and reverse in a temporary root), `crates/range-test/src/main.rs` (Modify: `fix-mount_option_add` with a forced failure of each health type), `checks-library/mapping/stig-ubuntu-24.04-v1r6.toml`, `docs/coverage.md` (Modify, MC1), `helper/install.md` (Modify: the files the step writes). This task runs only if CL2 confirmed A2. Otherwise it records in the answers document that the mount option checks stay advice, and changes their rows in `docs/designs/check_library_catalogue.md` to "Advice only".
10. **The watch period.** Needs: CL7. Files: `crates/gateway/src/watch.rs` (Create: the watch, rebuilt from the record at start), `crates/gateway/src/config.rs` (Modify: `watch_hours_default`), `crates/gateway/src/fix_flow.rs`, `crates/gateway/src/main.rs`, `crates/gateway/src/lib.rs` (Modify: `watch_hours`), `crates/gateway/tests/gateway_tests.rs` (Modify), `crates/cli/src/main.rs`, `crates/cli/tests/cli_tests.rs` (Modify: `fix approve --watch <hours>`), `packaging/config.toml` (Modify: `watch_hours_default = 0`), `scripts/tests/test_packaging.sh` (Modify: the five top-level keys, with the `[advisories]` table that CL5 asserts), `crates/xtask/src/main.rs` (Modify: `release-check` refuses `SEAWALL_TEST_WATCH_INTERVAL_SECONDS`), `crates/range-test/src/main.rs` (Modify: `watch`, `symlink-swap`, `delayed`).
11. **The outside review.** Needs: 1 to 10. Files: `docs/security-review.md` (Create), `crates/xtask/src/main.rs` (Modify: `release-check --tag` reads it), `.github/workflows/release.yml` (Modify, gate: runs `release-check --tag`), `SECURITY.md` (Modify: names the review record).
12. **Documents.** Needs: 1 to 10. Files: `docs/threat-model.md`, `docs/agents.md`, `docs/evidence-schema.md` (Modify: the new steps, the watch, `watch_passed` and `watch_failed`).
13. **The milestone's evidence.** Needs: 11, 12. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 8`), `docs/check-library-answers.md` (Modify: A9, the counts by class, the coverage reached, the range time).

### CL9 Ubuntu 26.04 LTS

**Pass when** the range cases of CL1 (`signed-plans`, `refused-forced`), CL2 (`default-expected`, `one-sudo`), CL3, CL4, CL7 and CL8, and those of the companion documents, pass on `ubuntu2604-default`, `ubuntu2604-clean` and `ubuntu2604-planted` (forwards 2207 to 2209), with a committed expectations file, the answers of "Questions that CL9 answers" recorded, the `integration` job's time measured again (RT1), and AGENTS.md rule 20 naming the third distribution.

**Tasks.** The advisories and mapping parts are CL9's tasks in the two companion documents.

1.  **The answers of CL9.** Needs: CL8. Files: `docs/check-library-answers.md` (Modify).
2.  **Parsers on 26.04.** Needs: 1. Files: `crates/protocol/tests/fixtures/<module>/ubuntu-26.04/` (Create: each module's output), `crates/protocol/src/parse/sudoers.rs` and any parser that the fixtures break (Modify), `crates/protocol/tests/parse_tests.rs` (Modify).
3.  **The range on 26.04.** Needs: 2. Files: `range/machines.toml` (Modify: `[image.ubuntu2604]`, three machines), `range/scope.toml` (Modify: three targets), `range/plants.toml` (Modify: 26.04 values), `range/up.sh` (Modify: `--distribution ubuntu-26.04`), `range/README.md` (Modify), `crates/range-test/src/main.rs` (Modify: the distribution list).
4.  **Checks on 26.04.** Needs: 3. Files: `checks-library/*.toml` (Modify: `distributions` and `finding_when_by_distribution` entries of each area file, listed in the task's checklist), `checks-library/expected/ubuntu-26.04.toml` (Create), `docs/designs/check_library_catalogue.md` (Modify: the 26.04 values).
5.  **Matrix leg.** Needs: 4. **Gate**, only if the range time of RT1 needs it: `.github/workflows/integration.yml`, `scripts/check-integration.sh`, `scripts/tests/test_check_integration.sh` (Modify: a third leg, O3).
6.  **Documents.** Needs: 4. Files: `AGENTS.md` (Modify: rule 20), `helper/install.md` (Modify: 26.04), `README.md` (Modify: the distributions).
7.  **The milestone's evidence.** Needs: 5, 6, and the CL9 tasks of the companion documents. Files: `crates/protocol/src/lib.rs` (Modify: `MILESTONE = 9`), `docs/check-library-answers.md` (Modify).

### Verification Plan

*   **Build:** `cargo build --workspace --locked` and `cargo run --locked -p xtask -- helper-build --check`.
*   **`scripts/check.sh`**, by step name: `fmt` (`cargo fmt --all --check`), `clippy` (`cargo clippy --workspace --all-targets --locked -- -D warnings`), `test` (`cargo test --workspace --locked`: the protocol parsers, tables and signatures, refused input, the helper's dependencies, the library, plants, evidence versions, gateway, executor, command line, and the companion documents' tests), `deny`, `gitleaks`, `shellcheck`, `docs` (`scripts/check_docs.py`), `runner`, `shell-tests`, `helper-build` (from CL0), and `release-check` (from CL6).
*   **`integration` job:** the aarch64 helper tests under `qemu-aarch64` (from CL0), `range/test-m1.sh`, `range/test-m2.sh` and `seawall-range-test --case refused-forced` (from CL0) until CL2, then `range/up.sh`, `seawall-range-test` and `range/down.sh`. From CL2, every range part of a pass condition is a named case of `seawall-range-test`: `refused-forced` (CL0), `signed-plans` (CL1), `default-expected`, `one-sudo` and the ported cases (CL2), `detect` and `time` (CL3), `scan` (CL4), the cases of the companion documents (CL5, CL6), `fix-<step type>`, `guard-reboot`, `two-keys`, `group-run`, `allow-file` and `restart-queued` (CL7), `symlink-swap`, `delayed`, `watch` and `firewall-persist` (CL8).
*   **Owner decisions:** gate-file changes under `## Gate changes` in each task's pull request body, with the owner's `Accepted by: owner <full sha>` comment (rule 8). CIS's answer and any lowered coverage target in the answers document.
*   **Weekly:** the drift job (from CL3) and the advisory feed job (from CL5), each opening an issue on failure.
