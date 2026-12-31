# Check library

*   **Author:** Filipe Oliveira
*   **Status:** Draft, revision 3
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

This document designs the check library of Seawall: broad coverage of Debian and Ubuntu LTS servers, on the scale of the CIS Benchmarks and the DISA STIGs.
It extends the base design of Seawall, [docs/designs/seawall.md](seawall.md) ("the base design" below), and keeps its parts: the helper as the trust boundary, checks built from closed lists, the approval model, the lock-out guard and the record.

The check library has four design documents:

*   This document, the core: the checks, the helper rewritten in Rust, approver-signed plans, the reversible fixes, and every decision that the other two share (the record version, the range, the check format).
*   [check_library_advisories.md](check_library_advisories.md): installed packages against the distributions' security data.
*   [check_library_profiles.md](check_library_profiles.md): custom profiles, exceptions, the mapping to CIS and STIG identifiers, and the published coverage measure.
*   [check_library_catalogue.md](check_library_catalogue.md): every check, one row each, with its reads, expected values, profiles, fix, STIG rule ids and range plant.

The check library brings Seawall to 342 checks in 17 areas, each with a reversible fix wherever a safe reverse exists.
A check is tied to the DISA STIG rules that it serves, where such a rule exists: the STIG column of the catalogue names them, and most checks have none.
It makes the base design's containment claim stronger: a target applies a change only when an approver's own key signed that exact change, so a compromised tool machine without an approver's key cannot change any target.

The Status columns of this document say which parts are built, and "What the check library changes" lists the parts that no other Status column covers.

## Vocabulary

The base design defines operator, approver, target, scope file, helper, check file, step type, finding, plan, fix card, saved state, lock-out guard, record, fingerprint and range.
The check library adds:

*   **Check:** one entry of the library with a stable id.
    A check reads one or more facts, decides a state, and for class `reversible` names one fix.
*   **Area:** one of the 17 groups of checks listed in "The areas".
    Each area has one area file.
*   **Area file:** the TOML file of one area in `checks-library/`, such as `ssh.toml`, with one `[[check]]` entry per check.
*   **Table-keyed fact:** a fact whose argument must be a key of a closed table, such as `file_meta <path id>`.
*   **Free-argument fact:** a read-only fact whose argument has a fixed form that cannot name a secret or a file, such as `sysctl <key>`.
*   **Setting id:** one entry of a closed table that a step type applies, such as `permitrootlogin-no`.
    The tables are Rust constants in the shared crate `crates/protocol`, compiled into the helper.
    The tool names the entry and never sends the value.
*   **Property-gated step:** a step type that takes a free argument, such as an account name, and applies only when the helper itself reads, at apply time, the property that the step repairs, such as an empty password.
*   **Object of a step:** the one file, path, unit, module or mount that a step changes.
    At most one plan's saved state holds an object at a time.
*   **Staged step type:** a step type that `crates/protocol` declares, with its tables, before the helper implements it.
    A check can name it.
    Until it is implemented, the check's findings get no plan and show the check's advice, as a human-only finding does.
*   **Approver key:** an Ed25519 key pair of one approver, used only to sign plans.
    Its public key is enrolled on each target by a person with root there.
*   **Signed plan:** the plan block ("Approver-signed plans") with an approver's SSH signature over it.
*   **Run:** one `check` request over its targets, identified by its `corr` value.
    A run is complete for a target when every check of the target's profile has a line.
*   **Current state** of a target: the lines of its latest complete run with the profile that the scope file gives it.
*   **Read line:** a record line of kind `read` that holds one fact value read in a run.
    Check lines name the read lines they used.
*   **Watch period:** an optional time after a fix's confirm in which the gateway re-runs the step's health types and reverses the fix when one fails.
*   **Range role:** what a range machine is for.
    `default` is the cloud image with only the helper and its accounts installed.
    `clean` is hardened so that every check is clean.
    `planted` has one weakness for each check, except the checks that only a variant plants or that no machine plants.
*   **Default-machine expectations:** the committed file of the expected state of every check on a `default` machine, `checks-library/expected/<distribution>.toml`.
*   **Profile, exception, mapping file, benchmark, coverage:** defined in [check_library_profiles.md](check_library_profiles.md).
    The built-in profiles `baseline` and `strict` are defined here, in "Profiles".
*   **Advisory data, feed, generation:** defined in [check_library_advisories.md](check_library_advisories.md), "Vocabulary".

## The Problem

The base design answers one question: which weaknesses that automated attackers use can a person close, safely and with a record?
The check library widens the question to the one a defender asks when choosing a server checker: does it check what my auditor checks?
The common answer in the field is a CIS Benchmark or a DISA STIG, each with a few hundred recommendations or rules for a Linux server.
The 4 checks of the base design answer that question with no, and the defender runs a second tool.

The move from attacker exposure to auditor parity is the owner's decision (2026-12-18): a defender keeps one tool only when it covers the benchmark.
Goal CG9 puts the checks that an attacker uses for initial access and privilege escalation first.

The existing tools that cover a benchmark leave three gaps:

1.  **Their fixes have no per-change reverse.** OpenSCAP can remediate (`oscap xccdf eval --remediate`) with the shell or Ansible fixes of its content, and hardening roles apply many settings at once.
    Neither saves the prior state of each change or reverses a change when the server stops working.
    A defender without a security team then avoids the fixes, because a broken production server costs more than a finding.
2.  **They run as root with content from elsewhere.** A scanner that interprets benchmark content as root on the server trusts that content.
    A compromised content source or tool machine runs code on every server.
3.  **Their records do not tie a reading to a change.** OVAL results and ARF reports can carry the items a scanner collected, so a reviewer can see what it read.
    They do not hold an append-only, chained record that ties each read to the finding, the approved fix, its health check and its reverse.
    Seawall's record does.

The library must also stay true.
A check that was right for one OpenSSH version can be wrong for the next, a distribution can change a default in a point release, and a benchmark renumbers its recommendations between versions.

Two more problems come with the size.
First, the helper: the shell helper that Seawall first shipped had 1609 lines for 7 facts and 3 step types, and the check library needs 49 facts, more than six times as many, with configuration parsing that is unsafe in root shell.
The owner decided that the helper becomes a Rust binary.
Second, the reach of a compromised tool machine: with 18 step types, an attacker who holds the executor can apply many more changes than with the base design's 3.
The owner decided (2026-12-18) that every change must carry an approver's signature, checked on the target.

## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| CG1 Breadth | Seawall checks 17 areas of a Debian or Ubuntu server: `ssh`, `sudo`, `accounts`, `pam`, `sysctl`, `kmod`, `files`, `scans`, `services`, `time`, `logging`, `audit`, `cron`, `mounts`, `firewall`, `boot` and `packages`. 342 checks in the catalogue, against the owner's target of about 280. | 49 facts and 18 step types in the helper. Each check is an entry in an area file. | The count is the catalogue's. |
| CG2 Reversible where safe | Each check whose fix has a safe reverse gets one. Every other check is human-only, and the areas table states why. | Step types that change one object and save it. Property-gated steps. The lock-out guard on every step. An optional watch period. | A health check sees only what it tests. A failure later than the watch period is named on the fix card. |
| CG3 Containment | A compromise of the tool's machine cannot run an arbitrary command on a target, and without an approver's private key it cannot change a target at all. | A Rust helper with closed tables, gated free arguments and no-follow file changes. Approver-signed plans checked by the helper. | An approver's key signs what its holder approves. A stolen key and an approver deceived about a plan are limits ("Approver-signed plans"). |
| CG4 Defaults tracked | A change of default in a new pinned image or snapshot fails the `integration` job of the pull request that brings the new pin in. A weekly job reports a change in the newest image and notifies the maintainers. | Per-distribution expectations, default-machine expectations, the drift job. | A server can take an update that changes a default between two weekly runs. |
| CG5 One helper anyone can rebuild | The helper is one static binary per architecture, and an operator can rebuild it from the source and get the checksum that the tool pins. | Reproducible builds through `cargo run -p xtask -- helper-build`, `helper/SHA256SUMS.release` for a release. | The operator trusts the pinned Rust toolchain. |
| CG6 Traceable | Each check that serves a STIG rule is mapped to it. The STIG mapping file is there, with each item still `unreviewed`. The STIG coverage is published once the items are reviewed and the command that writes `docs/coverage.md` is built. The mapping to CIS identifiers waits for CIS's answer, and CIS coverage is not published yet. | [check_library_profiles.md](check_library_profiles.md). | Seawall never claims compliance. |
| CG7 Packages | Every installed package below a fixed version of its distribution is a finding. | [check_library_advisories.md](check_library_advisories.md). | Human-only. |
| CG8 A check is data | A check that uses an existing fact and step type is an entry in an area file, a plant on the range and a line in a mapping file. Table-driven tests cover it with no new test code. | Table-driven tests over every check. | A new table entry, fact or step type is root code: it always gets a review of its plan and needs a new helper on every target. |
| CG9 Exposure first | The checks tagged `initial-access` or `privilege-escalation` come first in `seawall report`. | The `exposure` key. | Ordering only. No check is left out. |

The coverage targets are in [check_library_profiles.md](check_library_profiles.md), "Coverage targets".
They are an owner decision: fixes are added until they are met, and a target is lowered only where a fix cannot be made safe, with the reason recorded.

**Design size:** the base design's size holds: one operator and up to 20 targets per installation.
A full run of one target on the `strict` profile reads about 250 distinct facts with their arguments, in one helper call, and writes about 250 read lines and 278 check lines.

## Non-Goals

*   No package upgrade, install or removal by the tool.
*   No change that needs a reboot to take effect: kernel command line, bootloader password, audit immutable mode, partitioning.
    They stay human-only.
*   No CIS text in the repository or in the tool's output, and no claim of compliance or certification ([check_library_profiles.md](check_library_profiles.md)).
*   No other distribution than Debian 13, 12 and 11 and Ubuntu 26.04, 24.04, 22.04 and 20.04 LTS, except that `boot-os-supported` runs on every Debian and Ubuntu release and on RHEL, Rocky Linux and AlmaLinux 9 and 10.
    "Decisions" says what runs on each, and "What the check library changes" gives the Status.
*   No desktop, GUI or smart-card rules.
    Seawall's targets are servers.
*   No SCAP or XCCDF result files ("Future Improvements").
*   No check content from outside the repository.
*   No benchmark content, OVAL or audit script runs on a target.
    Only the helper runs there.

## What the library claims

A clean check means: the facts that the check read had, at this time on this target, values that the check accepts.
It does not mean that the target meets the benchmark recommendation that the check maps to.
Partial or stale evidence can prove a finding, never a clean state: a cut-off scan, a read past the deadline or old advisory data never gives `clean`.

## Open Questions

### Decided on 2026-12-18

The owner decided these questions.
This table is the decision record that the "Rejected by owner" entries of "Alternatives Considered" in the three documents refer to, with the trade-off the owner accepted.

| Question | Decision | Trade-off accepted |
| --- | --- | --- |
| Q1 How the helper grows | A Rust binary with the same modes, arguments and exit codes as today's shell helper, plus exit 3 for `apply` when another run holds the plan id or its nonce, and the form `apply cancel`. One file, one checksum per architecture | Operators can no longer read the helper as one script. A build and a reproducible-build check are needed |
| Q2 Library layout | One area file per area | A diff of one check sits in a file with other checks |
| Q3 Advisory data | The distributions' own feeds. OSV.dev only if it gives the same fixed versions | Two parsers instead of one |
| Q4 CIS content | Identifiers only, Seawall's own wording, never "compliant". The owner asks CIS in writing before CIS coverage is published | CIS coverage waits for CIS's answer |
| Q5 Firewall after a reboot | A boot unit that loads Seawall's firewall files. Advice only where ufw or firewalld is active | A unit file and two drop-ins of `nftables.service` on each target |
| Q6 Narrowing on the target | An optional root-owned allow file | A second place to look when a fix is refused |
| Q7 Ubuntu 26.04 LTS | Supported after Debian 13 and Ubuntu 24.04 | Ubuntu 26.04 servers wait |
| Q8 Exceptions | The finding stays a finding, with the exception attached | Readers of the record see both |
| Q9 Where the designs live | `docs/designs/` | None |
| O1 The range test's helper-checksum case | It puts a wrong value in a scratch copy of `helper/SHA256SUMS` | One case of the range test changed |
| O5 CIS coverage before CIS answers | Only STIG coverage is published. The CIS mapping files and CIS columns are generated only after the owner records CIS's answer | Defenders who use CIS wait |
| A1 Coverage targets | Kept. Fixes are added until they are met. A target is lowered only where a fix cannot be made safe, with the reason recorded | More fix work |
| Batched reads | One helper call per target per run, designed now | A new argument form of `inspect` |
| Watch period | Part of the check library | A gateway timer and two outcome states |
| Approver-signed plans | Adopted. Every `apply` carries an approver's signature that the helper checks | Each approver keeps a key, enrolled on every target by a person with root |
| Record version per line | `Event` carries the version of each line, so later versions write newer lines beside older ones | None |

### Decided on 2026-12-22

The owner decided this question too.
It replaces the earlier non-goal, which allowed no release older than Debian 13 and Ubuntu 24.04 LTS.

| Question | Decision | Trade-off accepted |
| --- | --- | --- |
| Older releases | Seawall covers Debian 12, Debian 11, Ubuntu 22.04 LTS and Ubuntu 20.04 LTS too, because older servers are the ones most likely to have open weaknesses | The helper works with older kernels and older tools, and each release needs its own range machines, expected states and advisory data. Debian 12 and Ubuntu 22.04 LTS have their machines and expected states. Until those of Debian 11 and Ubuntu 20.04 LTS are built, such a server gets only `boot-os-supported` |

### Decided on 2026-12-23

The owner decided how Git holds the helper's checksums.
Two pull requests that change the helper then merge without a rebase when their sources do not overlap.

| Question | Decision | Trade-off accepted |
| --- | --- | --- |
| The checksums of the helper in Git | `helper/SHA256SUMS` is a build output that Git ignores. Git holds the lines of a release only, in `helper/SHA256SUMS.release`. The comparison of a Linux and a macOS build is required for a release ("Decided on 2026-12-24") | `main` holds no reviewed value between releases. Somebody who installs from `main` trusts their own build, and can compare it with the summary of the check |

### Decided on 2026-12-24

The owner decided two questions.
The decision on Linux and macOS replaces the part of the decision of 2026-12-23 that made the comparison of the two builds a required check of each pull request.
GitHub often has no macOS machine for hours, and a change that was right then failed.

| Question | Decision | Trade-off accepted |
| --- | --- | --- |
| The comparison of Linux and macOS | A pull request, the merge queue and `main` need the Linux build only. A missing macOS build is shown as not compared, and a different one fails its own check without holding the merge. `release.yml` publishes nothing unless both builds equal `helper/SHA256SUMS.release` | A change that breaks the reproducible build can merge, and is then fixed before the next release. A release waits until GitHub has a macOS machine |
| Who has the last word on the explanations of the checks | The owner reads the texts of the SSH checks before they merge and sets the tone. For every other area, two reviews are enough: a reviewer who knows Linux, then a reader without that knowledge | The owner does not read every text |

### Assumptions

Each is marked where the document relies on it.
A part that relies on an assumption is built only after a run on the range checks it.

*   **A1.** `seawall-guard.service`, with `DefaultDependencies=no`, `After=local-fs.target` and `Before=sysinit.target systemd-sysctl.service systemd-modules-load.service ssh.service seawall-firewall.service`, runs before those units at boot on both distributions without an ordering cycle.
*   **A2.** A systemd drop-in with `Options=` applies to a mount unit that `systemd-fstab-generator` creates from `/etc/fstab`.
    A range run on both images confirmed it: the drop-in's options hold after a reboot, and at runtime `mount -o remount,<option>` or `systemctl reload <unit>` applies them.
    A plain `mount -o remount` keeps the options of `/etc/fstab`.
    `Options=` in a drop-in replaces the fstab options, so the drop-in carries all of them.
    If a target differs, `mount_option_add` does not ship and the mount-option checks stay human-only.
*   **A3.** Debian 13 mounts `/tmp` as tmpfs with `nosuid` and `nodev`.
    Ubuntu 24.04 keeps `/tmp` on the root file system.
    The default-machine expectations record what the images do.
*   **A4.** A GitHub-hosted `ubuntu-26.04` runner for a public repository has 4 vCPUs and 16 GB of memory, enough for 6 range machines of 1 GiB.
    A leg of the `integration` workflow runs at most six machines of 1 GiB on such a runner.
*   **A5.** OpenSSH 9.6 and 10.0 accept a `-` prefix in `Ciphers`, `MACs` and `KexAlgorithms`.
*   **A8.** `cvtsudoers -f sudoers` ships with `sudo` on both distributions and expands `@include` and `@includedir`.
    Runs on Debian 13 (sudo 1.9.16p2) and Ubuntu 24.04 (sudo 1.9.15p5) confirmed it.
    With no rights, it leaves out an included file that it cannot read and exits 0, so the helper replaces the include lines itself ("Sudo values").
    Its output does not name the file of a rule, so the helper also converts each drop-in alone.
*   **A9.** The drop-in `seawall.conf` of `nftables.service` ("The firewall boot unit") loads Seawall's tables again after a start, a restart, a reload and a stop of that service, whatever the state of `seawall-firewall.service` is.
    When that load fails, the drop-in restarts `seawall-firewall.service`, which loads once more and ends `failed` when it fails too.
    Container runs on Debian 12 and 13 and on Ubuntu 22.04 and 24.04 confirmed it, also for a start of `nftables.service` that fails.
    With the drop-in `00-seawall.conf`, container runs on the same releases let no connection to a restricted port through during a start, a reload or a restart.
    `ReloadPropagatedFrom=nftables.service` on the unit adds a second load after a reload while the unit is active.
*   **A10.** `ionice -c 3 -p <pid>` sets the idle I/O class of the helper with no right, and the programs that it starts later inherit it.
    A run as a plain account confirmed it.
    `rustix` has no `ioprio_set`, and the helper has no unsafe code.
    When `ionice` fails, the scan runs at the normal I/O class with the lowest CPU priority.
*   **A11.** `/usr/bin/getent` resolves names from directory services and running `DynamicUser` units on both distributions.
    When it does not name a running unit, its files are `unowned`: a false finding, never a false `clean`.
*   **A12.** The forced command passes standard input to `seawall-helper ask`, which sends it to the service with the words, before the service runs anything.
*   **A13.** CIS publishes a CIS Debian Linux 13 Benchmark: v1.0.0 since January 2026 and v1.1.0 since September 2026.
    "The CIS mapping" of [check_library_profiles.md](check_library_profiles.md) names the Debian benchmark it maps.
*   **A15.** The pinned apt snapshots of both distributions hold `qemu-guest-agent`, and its `guest-exec` and `guest-file-*` commands work on the range machines.

## Critical User Journeys (CUJs)

The journeys of custom profiles, exceptions, benchmarks and packages are in the two companion documents.

### CUJ 1: Check a fleet

*   **Given**: An installation with three targets, two on Debian 13 and one on Ubuntu 24.04, each with the Rust helper of the check library.
*   **When**: The operator runs `seawall check` and then `seawall report`.
*   **Then**: `check` prints the run's `corr` at once, then one line per target as each finishes, and exits as "Exit codes" says.
    Each target ran the checks of its profile that list its distribution, in one helper call.
    The record has one read line per distinct read and one `check` line for each such check and target.
    `report` groups the current state by area and puts the `initial-access` and `privilege-escalation` findings first.
    Nothing on the targets changed.

### CUJ 2: Fix a group of findings in one approval

*   **Given**: Six findings of the `ssh` area on one target, each from a reversible check.
    An approver whose key is enrolled on the target.
*   **When**: The operator runs `seawall fix plan --target web1 --area ssh`.
    The approver runs `seawall fix approve` with the six plan ids.
*   **Then**: The command line shows the fix card of each plan on the terminal, from the plan block that it is about to sign, and asks for a decision after each one.
    After the sixth `a`, it asks for the key's passphrase once, signs the six blocks, and sends the signatures.
    After any other end, it signs none of them.
    The gateway writes one `approval` line per plan with the key id and signature, and applies them one at a time.
    Each target-side `apply` checks its signature.
    When a plan's health check fails, the gateway reverses that plan, writes an `outcome` line with state `not_started` and reason `run_stopped` for each plan after it, and withdraws their approvals.

### CUJ 3: A compromised executor tries a change

*   **Given**: An attacker with the `seawall-exec` user and its write key on the tool's machine, and no approver's private key.
*   **When**: The attacker sends `apply sysctl_set net.ipv4.ip_forward-0 …` to a target, first with no signature, then with the signature of an old approved plan and changed arguments, then with an old plan's block and signature unchanged.
*   **Then**: The helper refuses each with exit 64 and the reasons `signature_missing`, `plan_mismatch` and `plan_replayed` (or `plan_expired`).
    The target is unchanged.

### CUJ 4: A distribution changes a default

*   **Given**: A maintainer moves the Ubuntu image pin of `range/machines.toml` to a newer build, in which a default changed.
*   **When**: The `integration` job runs on the pull request.
*   **Then**: The range test compares every check on `ubuntu-default` with `checks-library/expected/ubuntu-24.04.toml` and fails with the check id, the expected and the read state.
    The maintainer updates the file in the same pull request, so its diff shows the changed default.

### CUJ 5: A contributor adds a check

*   **Given**: A contributor wants a check for an SSH setting that an existing fact and setting id cover.
*   **When**: The contributor adds an entry with its explanation to `checks-library/ssh.toml`, a plant to `range/plants.toml`, the expected state to `checks-library/expected/` and the identifiers to the mapping files, and runs `scripts/check.sh`.
*   **Then**: The table-driven tests load the entry, evaluate it on its planted and clean values, check its profile and its mapping, and name a missing plant.
    The loader refuses the library when the new check has no explanation, and a test refuses its id in the list of the missing ones.
    The contributor writes no new test, but adds the check to the tests that hold a fixed list of the checks, which "Add a check" of [CONTRIBUTING.md](../../CONTRIBUTING.md) names.
    The `integration` job plants and checks it on each distribution.

### CUJ 6: An operator checks the helper before installing it

*   **Given**: An operator who downloads `seawall-helper-x86_64` from a Seawall release.
*   **When**: The operator follows `helper/install.md`, "Rebuild and compare": installs the pinned Rust toolchain, runs `cargo run --locked -p xtask -- helper-build --check-release` on the release's source, which compares the output's SHA-256 with `helper/SHA256SUMS.release`, and compares it with the release file and with what `seawall scope check` reports after the install.
*   **Then**: All four values are equal.
    A target whose helper differs is refused with `helper_checksum_mismatch`, as in the base design.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Builds on | The base design: its gateway, executor, record and fix flow | Owner |
| Distributions | Debian 13, Debian 12, Ubuntu 24.04 LTS and Ubuntu 22.04 LTS, then Ubuntu 26.04 LTS, Debian 11 and Ubuntu 20.04 LTS. The helper runs on Debian 11 and Ubuntu 20.04 LTS too. `boot-os-supported` runs on every Debian and Ubuntu release, and on RHEL, Rocky Linux and AlmaLinux 9 and 10. Release 8, CentOS Stream, Fedora, Oracle Linux and Amazon Linux get the answer of an unknown distribution | Base design. Q7. "Decided on 2026-12-22" |
| Helper | One static Rust binary per architecture, same modes, arguments and exit codes as the shell helper, plus exit 3 for `apply` | Q1 |
| Helper dependencies | `std`, `rustix`, `seccompiler`, `sha2`, `ed25519-dalek` and `crates/protocol`. `#![forbid(unsafe_code)]` in its own code. `panic = "abort"` | Owner. `ed25519-dalek` follows from signed plans. `seccompiler`, on Linux only and with no optional feature, sets the filter of the SSH fix and the firewall fix on the arguments of system calls with no unsafe code in the helper |
| Shared crate | `crates/protocol`: facts, argument rules, value forms, output limits, step types, tables, health types, parsers, Debian and RPM version order, the plan block and its signature check, exit codes. `std`, `sha2` and `ed25519-dalek` | Owner |
| Where configuration is parsed | In the helper, with the parsers of `crates/protocol`. Only the normalised value leaves the target | Author: the least data leaves the target, and one parser is tested on every host |
| Changes need a signature | Every `apply` carries an approver's SSH signature over the plan block. The helper verifies it against keys enrolled on the target | Owner |
| Guard on every step | Every `apply` takes a guard delay. A boot unit reverses every unconfirmed change before the services it can affect start | Review |
| File changes | No-follow opens, changes through the file descriptor, inode check at reverse | Owner |
| Reads | One helper call per target per run (`inspect batch`), with an output limit per fact | Owner |
| Scans | One file-system pass for every class, with its own deadline. A cut-off scan never gives `clean` | Owner |
| Library layout | One area file per area | Q2 |
| Profiles | `baseline` and `strict` built in, and custom profiles. `crates/checks` gives the checks of `baseline`, `strict` and a custom profile, and `check` runs the checks of each target's profile, from the scope key or `--profile` | Review |
| Staged step types | Declared in `crates/protocol` with their tables before the helper implements them | Review |
| Firewall after a reboot | `seawall-firewall.service` and two drop-ins of `nftables.service` on the target. They load only confirmed tables, before the network starts. They work beside ufw and firewalld. A check gives advice only where ufw or firewalld is active | Q5 |
| Target allow file | Optional `/etc/seawall-target/allow` | Q6 |
| Exceptions | The finding stays a finding, with the exception attached, bound to the finding's items | Q8 |
| Record | Version 2, whose kinds and states stay valid in later versions. Each `Event` carries its own version. Readers accept every version from 1 to their own | Owner |
| Helper versions | The gateway accepts the current and the previous helper for reads. The executor accepts only the current one | Review |
| Runs | A `check` request answers at once with its `corr`. The command line follows the run through `status` | Review |
| New tools | In Rust, unless thin glue around existing shell orchestration | Owner |

### What the check library changes

A part whose Status is `not built yet`, here or in another table, is not built, and every other part of this document is built.
The change that builds a part of this table deletes its row.

| Part | Section | Status |
| --- | --- | --- |
| Checks other than `boot-os-supported` on Debian 11 and Ubuntu 26.04 and 20.04 LTS, with the range machines and expected states of these releases | "Non-Goals", "Decided on 2026-12-22", "Keeping checks true to the distribution" | not built yet |
| The CIS mapping files, the one of the CIS Debian 13 benchmark among them, and the review of the items of the STIG mapping | "CUJ 5", "Mapping files" and "The CIS mapping" of [check_library_profiles.md](check_library_profiles.md) | not built yet |
| The profile folder of the gateway, and custom profiles in a run | "Custom profiles" of [check_library_profiles.md](check_library_profiles.md) | not built yet |
| `reverse --boot`, `seawall-guard.service` and the guard delay of every step type | "The Rust helper", "The lock-out guard on every step" | not built yet |
| The target allow file | "Rules of the helper", rule 7 | not built yet |
| The refusal `busy` for an object that another saved state holds | "Rules of the helper", rule 5 | not built yet |
| The list form of `fix_approve`, the group run, and the plan request for more than one finding with its `advice` list | "Approver-signed plans", "Approving several plans" | not built yet |
| The values behind the table names, except those of `paths` and `globs` that the facts read | "Step types" | not built yet |
| A batch for the plan-time reads of the fix flow | "Batched reads" | not built yet |
| The watch period | "Watch period" | not built yet |
| The checks of the catalogue that "Overview" of [check_library_catalogue.md](check_library_catalogue.md) does not name as built, with their area files | "The areas" | not built yet |
| A value of `shell_settings` that stays when an unknown line can change only another one, such as `TMOUT` before a line in root's `.bashrc` | "Facts" | not built yet |
| The current state in `status` without `corr` and its `exit`, in `fix_plan` and in the re-test timer | "Changes to the gateway's check flow", "Exit codes" | not built yet |
| Exceptions, with the record kind `exception` | "Exit codes", "Record" | not built yet |
| Lines of the states `not_started`, `watch_passed` and `watch_failed`, and with `placed.files` | "Record" | not built yet |
| `xtask release-check` | "Testing" | not built yet |
| The tests of the area files | "Testing" | not built yet |
| The switches `SEAWALL_TEST_FAULT` and `SEAWALL_TEST_WATCH_INTERVAL_SECONDS` of the Cargo feature `test-faults`, and the second gateway of `seawall-range-test` | "Testing" | not built yet |
| The plant actions that `crates/checks/src/plants.rs` refuses, the password `locked`, and variants other than `dpkg-unreadable`, `ufw-allow-ssh`, `two-managers`, `no-cron-allow`, `os-release-old`, `pam-modules-off`, `two-time-daemons`, `one-file-system` and `no-audit` | "Range formats" | not built yet |

The changes against the base design:

| Part | Base design | Check library |
| --- | --- | --- |
| Helper | Shell script, 7 facts, 3 step types | Rust binary per architecture, 49 facts, 18 step types |
| Helper checksum | SHA-256 of `helper/seawall-helper`, embedded by `include_bytes!` | `helper/SHA256SUMS` (current, generated) and `helper/SHA256SUMS.previous`, embedded by `include_str!` |
| `apply` | Words on the command line | The same words, and the signed plan block on standard input |
| Approval | The approver's group membership | Group membership and a signature with the approver's enrolled key |
| Lock-out guard | Two step types | Every step type, with a boot-time reverse of unconfirmed changes |
| Reads | One helper call per fact | One `inspect batch` call per target per run |
| Check files | One file per check, one fact | Area files, one or more reads per check, general comparisons |
| Health types | `ssh_reconnect`, `tcp_connect` | Adds `ports_unchanged`, `units_unchanged`, `fact_value`, fixed per step type, and an optional watch period |
| Plans | One plan per target at a time | One plan running per target at a time. An approval can name several plans, which wait and run in order |
| `check` request | Answers when done | Answers at once with `corr` |
| Record | Version 1 | Version 2: kinds `read`, `exception`, `data_import`, outcome states `not_started`, `watch_passed`, `watch_failed` |
| Range | Four machines, shell range tests | Twelve machines plus variants, `seawall-range-test` in Rust with the cases of "Testing" |

### The Rust helper

**Crates.** `crates/helper` (package `helper`, binary `seawall-helper`, following the workspace's short package names) has `src/lib.rs` with every mode as a function and a thin `src/main.rs`.
`crates/protocol` holds everything that the helper and the tool must agree on.
The gateway, the executor, the command line and `crates/checks` depend on `crates/protocol`, so the tool and the helper have one copy of every fact, form, table, step type and of Debian and RPM version order.
This replaced the earlier tests that held four copies of the lists equal.

**Same interface.** The modes, argument words, exit codes (0, 1, 2, 64, 3 for `apply` only and 4 for `ask` only, which [seawall.md](seawall.md), "The helper", gives), the one stderr line, the plan id and guard delay forms, the saved-state folder `/var/lib/seawall-target/` with a folder for each kind of fix, the lock, the transient timers and the `reverse-failed` marker stay as the base design and [helper/install.md](../../helper/install.md) define them.
The check library adds five things to that interface: `apply` reads a required signed plan block from standard input ("Approver-signed plans"), `inspect batch` reads its list from standard input ("Batched reads"), `load-tables` loads the table files of the confirmed firewall steps ("The firewall boot unit"), `load-ruleset` loads the operator's ruleset and those tables as one transaction (the same section), and `reverse --boot` reverses every unconfirmed saved state.
It changes one step type: `firewall_restrict_port` needs the enabled boot unit and keeps its table in a file.
The binary is installed at `/usr/local/sbin/seawall-helper`.
The `authorized_keys` lines run its mode `ask`, and the services behind the sockets run its mode `serve` ([seawall.md](seawall.md), "The helper", "The way in").

**Code rules.**

*   `#![forbid(unsafe_code)]` in `crates/helper` and `crates/protocol`.
    System calls go through `rustix` (`openat2` with `RESOLVE_NO_SYMLINKS`, `openat` and `statat` for the second way below, `fstat`, `fchmod`, `fchown`, `flock`, `mkdirat`, `renameat`, `unlinkat`, `futimens`, `umask`, `statx`, `setpriority`, `uname`).
*   **Opens with no link on the path.** Every open that must refuse a link goes through one function of `crates/helper/src/fsops.rs`.
    It calls `openat2` with `RESOLVE_NO_SYMLINKS`, which needs Linux 5.6.
    When the kernel answers `ENOSYS`, and after no other error, it takes a second way with the same guarantee, for Ubuntu 20.04 with Linux 5.4:
    *   The path is opened one part at a time with `openat`, from `/` or from the folder descriptor of the caller.
        Each folder on the way is opened with `O_PATH`, `O_DIRECTORY` and `O_NOFOLLOW`, and the last part with the caller's flags and `O_NOFOLLOW`.
        So a link at any part is refused, also one that appears during the walk.
    *   The errors are those of `openat2`: `ELOOP` for a link and `ENOTDIR` for another file in the place of a folder.
    *   It refuses with `EINVAL` what it cannot give, before it opens anything: a flag that no caller uses, such as `O_PATH`, `O_CREAT` with `O_DIRECTORY`, a resolve flag other than `RESOLVE_NO_SYMLINKS` and `RESOLVE_BENEATH`, a call without `RESOLVE_NO_SYMLINKS`, and a `..` part.
    *   There is no plain open to fall back to, and the helper keeps no state about the kernel: each open tries `openat2` first.
    *   The unit tests compare both ways on the same paths.
        The second way ran in containers of the four older releases with `openat2` answering `ENOSYS`, on a newer kernel.
        It has not run on Linux 5.4 yet.
*   `panic = "abort"`.
    A panic exits with a signal status.
    In `inspect`, the gateway records it as `helper_failed`.
    In `apply`, a panic after the saved state and the reverse timer exist leaves them, so the timer reverses the step, and the executor records `no_result`, as the base design does for a lost result.
*   External programs run with `std::process::Command`, by absolute path, with the environment cleared except `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`.
    Each runs in the folder `/`, as the SSH service does, so `sshd -T` gives the path that the server uses for a relative `HostKey`.
    No shell runs.
    The programs are `sshd`, `systemctl`, `systemd-run`, `nft`, `ss`, `usermod`, `chage`, `passwd`, `sysctl`, `modprobe`, `auditctl`, `augenrules`, `visudo`, `cvtsudoers`, `findmnt`, `mount`, `timedatectl`, `apt-config`, `aa-status`, `dpkg`, `dpkg-query`, `getent` and `ionice`.
    Each is a table entry of `crates/protocol` with its path in each family of distributions.
    A program that the family of the system does not have never starts.
*   Each name of a unit, a program, a file, a folder or a PAM service that differs between the families stands once, in `crates/protocol/src/names.rs`.
    A row has a value for the Debian family, and for the Red Hat family a value or none.
    The helper takes the family from the `ID` line of `/etc/os-release` alone, so Debian testing, which has no `VERSION_ID`, has one too.
    The services of the firewall fix and of its undo take it from `/usr/lib/os-release`, because they have no `/etc/os-release`.
    A valid `ID` of another distribution gives the names of the Debian family.
    When the line is missing, repeated or malformed, only the names that both families share are known.
*   `cargo deny` checks the helper's dependencies with the rest of the workspace, with the two musl targets in `deny.toml`'s `[graph] targets`.
    `crates/helper/tests/dependencies.rs` fails when `cargo metadata` shows a direct dependency of `helper` other than `protocol`, `rustix`, `seccompiler`, `sha2` and `ed25519-dalek`.
*   The library builds on every host, so `cargo test --workspace` runs the argument checks, the parsers and the signature checks on macOS.
    Off Linux, `main` prints `seawall-helper: Linux only` and exits 64, as "Linux-only code" below says.

**Reproducible builds.** The Rust build tool `crates/xtask` (package `xtask`, `publish = false`) has the subcommand `helper-build [--target <triple>] [--check-release]`.
It builds `-p helper --profile helper --locked` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, with the flags set by itself in `CARGO_ENCODED_RUSTFLAGS`: `-C target-feature=+crt-static -C linker=rust-lld -C link-arg=-T<workspace>/target/xtask/no-comment-<hash>.ld --remap-path-prefix=<workspace>=/seawall --remap-path-prefix=<cargo home>=/cargo`, so the bytes do not depend on the folders.
The linker script `crates/xtask/no-comment.ld` drops the `.comment` section, where `rust-lld` writes a version text that differs between macOS and Linux.
The flag names a copy whose `<hash>` covers the script and the version of the metadata scheme.
So cargo rebuilds after a change to either.
`xtask` is also the `RUSTC_WRAPPER` of that build, around the caller's own wrapper.
Cargo mixes the host triple into the `-C metadata` value of a crate through the build scripts (cargo issue 8140).
So for each crate built with `--target`, the wrapper replaces that value with a hash.
The hash covers the scheme version, the package name and version, the crate name, the crate types and the target.
It also covers `--test`, the `--emit` values, the enabled features and the `-C` values that hold no host path.
Two builds of one crate that differ in features or codegen settings never share a value.
The bytes then do not depend on the build host either.
It copies the outputs to `target/helper/seawall-helper-x86_64` and `target/helper/seawall-helper-aarch64`.
Without `--target`, it then writes `helper/SHA256SUMS` and the digest of the helper's inputs.
With `--check-release`, it first fails when either SHA-256 differs from `helper/SHA256SUMS.release`.
The profile `helper` in the root `Cargo.toml` has `inherits = "release"`, `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` and `debug = false`.
`scripts/check.sh`, `range/up.sh`, `range/domain/up.sh`, `.github/workflows/ci.yml`, `.github/workflows/release.yml` and `helper/install.md` all use this one command.

**`helper/SHA256SUMS`** has exactly two lines in `sha256sum` form, in this order: `<64 hex>  seawall-helper-x86_64` and `<64 hex>  seawall-helper-aarch64`.
`helper-build` generates it, and Git ignores it, so two changes to the helper do not conflict in it.
`helper/SHA256SUMS.inputs`, also generated and ignored, holds the SHA-256 digest of the inputs: `Cargo.lock`, `Cargo.toml`, `rust-toolchain.toml` and every file below `crates/helper`, `crates/protocol` and `crates/xtask`, without Markdown files and names that start with a dot.
The digest covers the path, the length and the bytes of each file, so a copy of the tree gives the same value.
`helper-build` refuses to run when the files of `crates/xtask` differ from the ones that the running program was compiled from, because the build settings are part of that program.
`crates/gateway/build.rs` compares the digest with the tree, through the library of `crates/xtask`.
Missing sums fail every build.
An old or missing digest fails a release build and gives a warning in a debug build.
The build script never compares the sums themselves, because a build of the gateway has nothing to compare them with: that needs a build of the helper.
The digest of the inputs shows old sums, and the jobs `helper-sums` and `helper-compare` of `ci.yml` compare real builds.
`helper/SHA256SUMS.release` is tracked and has the same form for the newest release, or no line before the first release.
The release task writes it, and `release.yml` compares its own builds on Linux and on macOS with it before it publishes.
The job `helper-sums` of `ci.yml` fails when the Linux build is wrong or missing, and its summary shows the lines of the base and of the head.
The job `helper-compare` fails when the macOS build gives other lines than the Linux build, and says so when there is no macOS build to compare.
`helper/SHA256SUMS.previous` has the same form for the helper of the previous release, or no line before the first release that changes the helper.
The release that changes the helper copies the `helper/SHA256SUMS.release` of the last tag into it.

**The gate.** `scope.rs` gets `expected_helper_checksums() -> &'static HelperSums` from `include_str!` of both files.
The executor accepts only a current line.
The gateway accepts a current or a previous line for reads, and `scope check` names the targets on the previous helper.
A read that the previous helper refuses with 64 because it does not know the fact, or the id in the fact's argument, fails with the reason `helper_too_old`, in a batch and in a single `inspect` call.
For a fact, the refusal must be exactly `seawall-helper: unknown fact`.
For an id, it must be exactly the reason that "Batched reads" gives for the table of that fact.
The gateway checks each id against its own tables before it sends it, so only an older helper refuses one.
Any other refusal stays `helper_refused`.
`helper_checksum` never fails with `helper_too_old`, because every helper knows it.
A check that is not a finding, and whose failed reads all have that reason, is `not_checked` with `helper_too_old`.
When another read failed too, the check is `check_failed` with the reason of that read.
The gate's record line has `outputs.expected`, an object `{"current": {"x86_64": <hex>, "aarch64": <hex>}, "previous": {…}}`, `outputs.helper_arch` (`x86_64`, `aarch64` or `none`) and `outputs.helper_version` (`current`, `previous` or `none`).

**The checksum files in code.** `crates/protocol/src/sums.rs` has `pub enum Arch { X86_64, Aarch64 }`, `pub struct HelperSums { pub current: BTreeMap<Arch, [u8; 32]>, pub previous: BTreeMap<Arch, [u8; 32]> }`, `HelperSums::parse(current: &str, previous: &str) -> Result<HelperSums, SumsError>` and `HelperSums::matches(&self, hex: &str) -> SumMatch`, with `SumMatch::Current(Arch)`, `Previous(Arch)` or `Unknown`.
`parse` reads two-space lines `<64 hex>  seawall-helper-<x86_64 or aarch64>`, each architecture at most once per file, and `previous` can be empty.
The helper never embeds the file, because its own hash is in it.
The gateway embeds both files with `include_str!` in `crates/gateway/src/scope.rs` (`pub fn expected_helper_checksums() -> &'static HelperSums`), and the executor calls that function through the gateway library.
The gateway accepts `Current` for every operation and `Previous` for reads only: `fix_plan` refuses a target on the previous helper with `helper_too_old`.
`Unknown` keeps the base design's mismatch refusal.
While `helper/SHA256SUMS.previous` is empty, `helper_too_old` cannot occur.
A version 1 gate line keeps `outputs.expected` as one hex string: the line that matched, or else the current line of the target's architecture.

**Shared argument checks.** `crates/protocol/src/args.rs` holds `valid_account_name`, `valid_port`, `valid_package_name`, `valid_plan_id`, `valid_guard_delay` and the other word forms, and `Fact::check_arguments(&[&str]) -> Result<(), ArgError>`, which `crates/gateway/src/read.rs` and the helper both call.
`crates/protocol/src/facts/` holds one record for each fact, in the file of the fact or of the facts that share a parser: the name, the forms of the arguments and of the value, the output limit, and whether the helper reads the fact.
`mod.rs` there holds the closed list, sorted by name, and `crates/helper/src/inspect/` holds the reads in files of the same names.
Only `config_value`, `pam_stack` and `limits` share one file for their reads, `crates/helper/src/files.rs`.
`crates/protocol/src/tables.rs` holds `ACCOUNTS`, `NEVER_LOCKED`, `NEVER_NOLOGIN` (the accounts that `account_nologin` never changes), `LISTENING_VALUES` and the 11 tables of "Step types".
The executor and `crates/checks` use the same functions and tables and keep no copy.

**One recipe for each fix.** `crates/protocol/src/recipe.rs` describes each step type that the helper performs as a `Recipe`: typed actions, with no program run and no file opened.
`Recipe::new(step, words, plan_id, family)` gives a title, the effect in plain words, what to make sure of first, the reason for the fix, its worst effect, the rights that it needs, and these lists.
The worst effect of a step type with a table is that of the table entry that the words name ("Step types", "Tables").
The lists are:

*   `before`: what must hold before anything changes.
*   `first`: what the helper makes before it saves anything, also with a guard delay.
    Only the firewall fix has an entry, the table folder.
    The undo leaves it in place.
*   `save`: what the helper keeps for the undo.
*   `change`: the change, with the checks that it took effect.
*   `keep`: what makes the change last over a restart.
*   `take_back`: how to remove what `keep` wrote.

`undo` gives the actions of the undo.
The one of `firewall_restrict_port` ends with the action `Repeat`, which deletes the table and checks that it is gone, and does both again for a few seconds while the check fails.
For `account_lock`, they depend on the saved status letter and expiry date.
Every program call that the write side makes itself is a variant of the closed enum `Call`, reads included, and no variant takes a free word.
The checks for password login and for the restricted port also read a fact through `inspect/`, which runs its own fixed programs.
`sentence()` says in one sentence what an action does.
`undo_sentences()` says who takes the change back later, with which command, and what comes back.
It also says that a restart of the gateway loses an applied plan, and names the `reverse` that root then runs on the target.
For the firewall fix, it says last that the table folder stays after an undo.
The helper and the fix card both read `first`, `save`, `change` and `keep` from the recipe.
The card leaves out `before`, because its checks change nothing.
`Recipe::text` writes down everything that the recipe says, one quoted value for each line: the title, the effect, the preparation, the reason, the worst effect, the rights, the sentences of the undo, each action of each list, the marks of the table file, the undo for each case of the saved state, and the undo timer of a step with a guard delay.
An action gives its sentence and each value that it holds, also the ones that the sentence leaves out, such as the words of a program, its input and the text of a file.
`Recipe::checksum` is the SHA-256 of that text, and the plan block holds it ("Approver-signed plans").
The recipe for SSH names the unit that the helper reloads, so it has one text and one checksum for each family.
The block does not name the family: `Recipe::of_block` gives the recipe of the family whose checksum is in the block.
The checksum covers the description of the fix, and not the code that carries it out: the runner and the `judge_` functions.
The gate covers that code, because it reads the checksum of the helper binary.
`Rights` describes the folders and the capabilities that a fix needs.
The units of the SSH fix and the firewall fix give exactly these rights, and a test compares them ([seawall.md](seawall.md), "The service of the SSH fix" and "The service of the firewall fix").
The helper runs the account fix as full root.
`Rights::today` says in the fix card which of the two holds.
The fixes for SSH and for accounts are as strong as root, and their `rights` say so.

**The same fix by hand.** `crates/protocol/src/by_hand.rs` turns a recipe into commands for `/bin/sh`, with a sentence, a check and an undo, and `seawall fix manual` prints them.
The words, inputs, file contents and modes come from the recipe.
Each variant of `Action`, `Call` and `Check` has an arm there, so a new one does not compile before somebody decides what a person does for it.
`Recipe::differences` lists the only differences that are allowed:

*   `OwnTable`: the firewall table is `manual-port-<port>`, with its rules in `/etc/seawall-manual`.
    Its own unit and a drop-in of `nftables.service` load it, so a person can remove it without knowing Seawall.
    The text says that the commands do not make the table folder of Seawall.
    The unit has the `After=` and `Before=` lines of `helper/seawall-firewall.service` and waits for no mount.
    The drop-in does not close the gap of a reload: the port is open for a moment, and the text says so.
    The rules file has spaces where the recipe has tabs, because a shell can take a pasted tab as a completion key.
*   `PlainTimer`: the undo timer has its own name and runs plain commands.
    It is a transient unit, so a restart ends it.
*   `NoSavedState`: the commands keep the earlier state in `/root`, and Seawall knows nothing of it.

The text looks first whether an earlier run left something, because a second run keeps the changed state as the earlier one.
The confirm step stops the timer and then its service, because a stop of the timer alone does not end an undo that runs already.
The undo of the person restores the earlier state first and then stops both, as `reverse` does.
So an undo that is cut off still has its timer, and an undo stops the timer only when it worked: for SSH when its script worked, and for the firewall when the table is gone.
Another program that changes the rules can make the delete of the table fail.
The undo deletes the table once and lists the tables.
When the table stays, the timer stays too, and the text says that the rules are still loaded and that the person runs the undo again.
A table counts as gone only when `nft list table` answers `No such file`, so a listing that fails for another reason keeps the timer.
Nobody can run the timer again, so its command tries the delete up to 5 times, with a pause of a second before each.
The text has no lock, so this stop can end a run of the timer at any moment.
So each run of the undo script copies the earlier drop-in to a name of its own and renames it, and the drop-in is never half written.
The account has no timer, so the text asks for a second login with another account first.
The text writes the changed files to the disk with `sync -f /etc`, where the helper syncs each file and its folder.
For SSH and an account, `sync -f /root` writes the undo script and the earlier state to the disk before the first change.
The command prints the text for a plan in any state and does not say the state, although `plan_show` gives it.
The step of a plan that ended `unknown` is perhaps applied.
The commands then keep the changed state as the earlier one.
So the text sends the person to `seawall fix settle` first, and lets them go on only when the state is then `failed` or `reversed`.
The change by hand leaves a waiting plan pending in the gateway, which does not see it.
Only a decline by an approver ends the plan early, and the text names `seawall fix decline`.
An approval after it does not look for the finding again, so the helper saves the changed state as the earlier one, and a later `reverse` ends `reversed` without the old setting.
For the firewall, Seawall's table then comes beside the hand-made one, which stays after the reverse.
So the text says before the first step not to approve the plan, until when it stays open, and that the target takes no other fix until then.
For a declined plan, the text has another second line and another warning, and no advice about an applied or an unknown plan.
It gives no date of the decline, because its SHA-256 goes into the line of the decline, which has the time.
The JSON has the same warning in the field `warning`.
The undo of the firewall removes the two folders that the text can make, `/etc/seawall-manual` and `nftables.service.d`, when they are empty.
The second one can be the operator's own, so the text leaves the mark `made-nftables.service.d` in the first one when it makes it, and removes the folder only with that mark.
The mark stays as long as the folder, because the tables of several ports share both.
The name `/etc/seawall-manual` belongs to the text, so the undo removes that folder without a mark, also when it was there empty before.
The text tells the person to save it before the first step: a restart of the gateway loses the plan, and only the text has the undo of the firewall.
It sets `LC_ALL=C` first, because its sentences name English words and `ls` answers in the language of the session.
It stops at an sshd drop-in that is a link, as the helper does.
`sshd -T` shows only the global values, so before the reload a `grep` also shows the `Match` blocks, the `Include` lines and the keywords that `ssh_password_login` reads.
The shell of root expands the file pattern of that `grep`, because a hardened server can let only root list the folder.
The person goes to the undo when a `Match` block turns the password on, or holds an `Include`, which the helper refuses too.
The text is stricter than the helper in one case: with `UsePAM no`, the helper accepts a server or a block that turns on only keyboard-interactive login.

The write side of the helper has three parts:

*   `crates/helper/src/runner.rs` carries out the actions.
    It is the only file of the write side that starts a program or changes a file of a fix.
*   `crates/helper/src/saved.rs` holds the saved state of a plan and its name for `pending`.
    It changes only the folders of the two.
*   `crates/helper/src/write.rs` holds what every step type shares: the order of the modes, the locks, the nonce, the marks and the exit codes.
    It makes the two lock files and changes no other file.

`crates/helper/tests/runner_only.rs` reads the source of both crates and holds each file to a table of the names that it can use.
It fails when a file can change something that its entry in the table does not allow, and when `write.rs`, `saved.rs` or a new file can start a program.
The files of `inspect/` also start programs, to read facts, and the test keeps `write.rs` and `saved.rs` from using them.
A file that is not in the table can use none of the guarded names, so a new file is refused until the table lists it.
The test reads text and knows no types.
It catches a mistake, and it does not catch an author who hides a call on purpose, for example behind a function pointer that `runner.rs` gives out.
Clippy's `disallowed-methods` does not replace it, because clippy on macOS does not see the Linux-only files.

**Linux-only code.** `crates/helper/src/lib.rs` holds the argument and plan parsing, which is portable.
`inspect/`, `files.rs`, `write.rs`, `runner.rs`, `saved.rs`, `fsops.rs`, `run.rs` and `tries.rs` are `#[cfg(target_os = "linux")]`.
Off Linux, `main.rs` prints `seawall-helper: Linux only` to standard error and exits 64.
`tests/refused_input.rs` and `tests/runner_only.rs` run everywhere.
`tests/binary.rs` and `tests/dependencies.rs` start with `#![cfg(target_os = "linux")]`.
`crates/range-test/src/main.rs` is the same: off Linux it prints `seawall-range-test: Linux only` and exits 64.

**The aarch64 tests.** `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` sets the same flags in `CARGO_ENCODED_RUSTFLAGS` and the same rustc wrapper as `helper-build`, and `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64`.
So the flags live in one place, and the build needs no `.cargo/config.toml`.
For aarch64 it leaves out the one test that sets the filter of the two fixes, because QEMU answers `ENOSYS` to the system call `seccomp`.
The `integration` job installs `qemu-user` and `qemu-user-binfmt`, whose binfmt entry lets `tests/binary.rs` start the aarch64 binary.

**The range seed.** `range/up.sh` copies the helper binary into the cloud-init seed with `mcopy`, as it copies `user-data`, and sizes the seed at 64 MiB (`mkfs.vfat -C ... 65536`), because a static helper of a few MiB does not fit a 1024 KiB seed in base64, and the package lists of an Ubuntu release take up to 26 MB ("Range formats").

**Fixture secrets.** Parser fixtures carry only the fake secrets `seawall-fixture-secret-<n>`.
`.gitleaks.toml` has one allowlist for that pattern under `crates/protocol/tests/fixtures/`.
Tests that sign make their keys at run time from a fixed 32-byte seed array in the test code, and fixtures hold public keys and signatures only.

**Rebuild and compare.** `helper/install.md` has a section for the operator: install rustup, which reads `rust-toolchain.toml` and its two musl targets.
Run `cargo run --locked -p xtask -- helper-build --check-release` in the release's source tree.
Compare the outputs with the release files.
After the install, `seawall scope check` prints the installed checksum.

**`helper_checksum`.** The helper opens `/usr/local/sbin/seawall-helper` with no-follow, hashes the file it opened, and prints the value, as today.

### Approver-signed plans

A target applies a change only when an approver's key signed the exact change.
The base design's approval stays: the approver's group membership on the tool's machine, the `approval` line, the executor.
The signature is added on top, and the helper checks it, so a compromised gateway or executor cannot apply anything that no approver signed.

**The approver's key.**

*   **Kinds.** `ssh-ed25519`, and `sk-ssh-ed25519@openssh.com` for a FIDO hardware key.
    No other kind is accepted.
    `docs/install.md` and `helper/install.md` offer the hardware key first, because it signs only when a person touches it.
*   **Creation.** `seawall key create`, run as the approver, writes an Ed25519 key pair in OpenSSH form to `~/.config/seawall/approver_ed25519` (mode 0600) and `.pub`, encrypted with a passphrase that it requires.
    A hardware key is created with `ssh-keygen -t ed25519-sk -C <key id> -f ~/.config/seawall/approver_ed25519`, because `seawall key show` takes the key id from the comment of the `.pub` line.
    `seawall key show [--key <file>]` prints the enrollment line `<key id> <key type> <base64 public key> <user>`.
    The key id matches `^[a-z0-9][a-z0-9-]{0,31}$` and is chosen by the approver.
*   **Enrollment on a target.** A person with root on the target adds the line to `/etc/seawall-target/approvers` (owner root, mode 0644, a regular file), as `helper/install.md` describes.
    Seawall never writes this file, so a compromised tool cannot enroll a key of its own.
    The file holds at most 64 lines of `<key id> <key type> <base64 public key> [comment]`, and lines starting with `#`.
    One line can be exactly `hardware-keys-only` ("Hardware keys only" below).
    A file that is missing, not owned by root, writable by group or others, a link, or with a line of another form is invalid: every `apply` is refused with `approvers_file_invalid`, and `confirm` and `reverse` still work.
*   **Hardware keys only.** The line `hardware-keys-only`, at most once and anywhere in the target's approvers file, makes the target take hardware keys only.
    An `ssh-ed25519` key in such a file makes it invalid with the reason `file_key`.
    Without the line, both kinds pass, which is the default.
    The line is no comment, so a helper that does not know it refuses the whole file with `bad_line` and fails closed.
    A key line has at least three fields, so `hardware-keys-only` stays a legal key id.
    The line checks the key type, and each hardware signature needs the touch flag.
    Neither proves that the key lives in a device, because software can make a key of that type.
    So the person with root enrolls only a key that they know was made on one.
    The choice is one of each target: `/etc/seawall/approvers` on the tool's machine does not take the line.
*   **Enrollment on the tool's machine.** `/etc/seawall/approvers` (root, 0644) holds `<key id> <user> <key type> <base64 public key>` per approver.
    The gateway reads it to check, before any target call, that a signature verifies and that the key belongs to the calling user.
    `/etc/seawall/approvers-revoked` holds the SHA-256 fingerprints of revoked keys.
*   **The fact `approver_keys`** prints `<key id> <SHA256 fingerprint>` per enrolled key, `none`, or `invalid <reason>`.
    The line `hardware-keys-only` comes before the keys when the file has it and at least one key.
    `seawall scope check` reads it on each target that passes the gate and lists, per target, the approvers of the tool's machine whose key is missing (`key_missing`) and every revoked key that is still enrolled (`key_revoked`).
    A key that `/etc/seawall/approvers-revoked` lists is never reported missing.
    When the whole first line of the value is `hardware-keys-only`, no `ssh-ed25519` key is reported missing.
    An invalid approvers file on the target prints `target_approvers_invalid <reason>`, and a read that fails, or approvers files of the tool's machine that do not load, print `approver_keys_unread <reason>`.
    Each such line makes the command exit 1, while the target's state stays that of the gate.
*   **Rotation.** Enroll the new key on every target and on the tool's machine, sign with it, then remove the old lines.
    Both keys work in between.
*   **Revocation.** Add the fingerprint to `/etc/seawall/approvers-revoked`, which makes the gateway refuse it at once with `key_revoked`, and remove the line from every target, which `scope check` then confirms.
    The gateway sends no `cancel` for a block of a revoked key, neither at its start, nor after a failed `apply`, nor for a `fix_settle`, so the target of such an open plan stays busy until the block expired ([seawall.md](seawall.md), "Unfinished actions").
    A plan signed with the key before the revocation can still reach a target until its `not-after` time if an attacker holds the executor, at most `plan_expiry_seconds` (up to 7 days).
    The fix card says so, and `helper/install.md` tells the operator to remove the line on the targets first when a key is lost.

**The plan block.** The gateway builds it at `fix_plan` and stores it with the plan.
It is ASCII, eleven lines, each ending in a line feed, with no other bytes:

```text
seawall-plan 2
target <target name>
host-key <SHA256 fingerprint of the target's pinned host key, as ssh-keygen -l prints it>
plan <plan id>
finding <check id>[ <account or port>]
step <step type>
args <the argument words of apply, separated by one space, or ->
guard <guard delay in seconds, or - for a step that has no guard delay>
recipe <SHA-256 of the recipe's text, 64 lowercase hex digits>
not-after <UTC time, YYYY-MM-DDTHH:MM:SSZ>
nonce <32 lowercase hex digits from the gateway's random source>
```

`finding` names what the plan fixes, and has the account or the port when the check has one finding for each of them.
The helper checks only its form, because it cannot know whether a finding is true.
`recipe` is the checksum of the recipe for the step, its words, the plan id and the guard delay ("One recipe for each fix").
`guard` is `-` for a step that `apply` runs without a guard delay, until every step is guarded ("The lock-out guard on every step").
`not-after` is the plan's expiry, `plan_expiry_seconds` after the plan was made.
`crates/protocol/src/plan_block.rs` writes and parses the block, so the gateway, the command line and the helper share one form.
A block of version 1 has no `finding` and no `recipe`, and every part refuses it with `plan_malformed`.

**Signing.** The signature is an OpenSSH signature (`SSHSIG`, the form of `ssh-keygen -Y sign`) with the namespace `seawall-plan` and hash `sha512`, over the block's bytes.

*   **The fix card.** `crates/cli/src/commands/screen.rs` makes it from the plan block, the recipe of the command and the values that nobody signs.
    `fix plan`, `fix approve` and `fix export` print it.
    It says what the fix does, why, with which rights, what can go wrong and how to undo it.
    Each statement has a source: the recipe, a value of the block, or neither.
    The renderer puts `(not signed)` after each statement with neither source: the time of the finding, the health checks and what follows them, the fingerprint of the key and the fixed texts of the command.
    The renderer adds only this mark, the labels of the rows, the numbers of the list and the key line of the question.
    The texts that the card needs are in the recipe, so its checksum covers them and the approver signs them.
    The card does not name the service behind a port, because the finding does not hold it.
*   **The question.** After each card, `fix approve` asks `[a] approve   [d] decline   [m] show the commands   [Enter] do nothing`.
    Only `a` goes on.
    `m` prints the commands of `fix manual` and asks again, and so does any other text, without the commands.
    Enter alone and the end of the input end with `not_approved`.
    `d` asks for a reason and declines the plan at the gateway, as `seawall fix decline <plan>` does, and ends with `declined`.
    Then the command signs and sends nothing, also for the plans before.
    A decline writes a `decline` line, and the plan can then never run ([seawall.md](seawall.md), "Processes on the tool's machine", `fix_decline`).
    The commands by hand come only after the gateway confirmed the decline.
    Another approver can approve or decline the plan while the question waits.
    The gateway then refuses the decline, and the text says that nothing was declined.
    A decline carries no signature: a signature over the block is an approval, whatever the person meant by it.
    The card and the question go to `/dev/tty` and the answer comes from there, so nobody answers a question about a card that went to a file.
    The command drops the keys that were pressed before a question, with `tcflush`.
    When more text follows the line with the reason, it drops that text and asks for the reason again, so the record never keeps only the first line of a pasted text.
    The question is not a lock, because a program that runs as the approver can type the letter too.
    No option answers it.
*   **On the tool's machine.** `seawall fix approve <plan>...` asks the gateway for each block (`plan_show`), refuses a plan whose `state` is not `pending` (`plan_not_pending`), reads the key file, shows the fix card of each plan and asks its question, asks once for the key's passphrase, signs each block with the `ssh-key` crate, and sends `fix_approve`.
    The row `Finding` comes from the block, so the approver signs the finding that the card shows.
    The answer also names the check outside the block, and a name that differs from the block is `bad_response`.
    The health checks come from the gateway, and the signature does not cover them.
    The command takes only the health checks of the block's step there, and any other value is `bad_response`.
    The command also computes the checksum of its own recipe and compares it with the block.
    When the two differ, it ends with `recipe_mismatch`, because the texts of the card are not those of the recipe in the block.
    All of these come before the card, the passphrase prompt and any signature, and `fix plan` and `fix export` make the same checks.
    With several plans, it sends one `fix_approve` for each, in the order given, and stops at the first plan that does not end `applied`.
    `--key <file>` chooses the key.
    `--signer ssh-keygen` runs `/usr/bin/ssh-keygen -Y sign -n seawall-plan -f <key>` on each block instead, for a hardware key.
    Both need a person: standard input is a terminal and `/dev/tty` opens (`terminal_required`, before any request), and an `ssh-ed25519` key file has a passphrase (`key_not_locked`).
    The passphrase is read from the terminal, never from a pipe.
    With `--signer ssh-keygen`, a key path that is a symbolic link is resolved first, and the check and `ssh-keygen` both get the resolved path.
    `ssh-keygen` runs with no `SSH_AUTH_SOCK` and no `SSH_ASKPASS`, and with `SSH_ASKPASS_REQUIRE=never`, because an ssh-agent or an askpass program can sign with no person.
    A hardware key file needs no passphrase, because the touch is its lock.
*   **Off the tool's machine.** `seawall fix export <plan>... --out <folder>` writes each block as `<plan id>.plan`.
    The approver copies the folder to their own machine, checks each block, runs `ssh-keygen -Y sign -n seawall-plan -f <key> <plan id>.plan` on each, copies the `.sig` files back, and runs `seawall fix approve <plan>... --signatures <folder>`.
    This keeps the key off the tool's machine.
    `--signatures` needs no terminal and no key, and it asks nothing, because the person decided on the machine that signed.
    It prints the cards on standard output, or on standard error with `--json`, and so does `fix export`.
*   **With no signature.** `seawall fix manual <plan>` asks for the block in the same way and prints the change as commands for a person with root on the target ("The Rust helper").
    It signs, approves and changes nothing, so an operator can run it.
    For a declined plan, it prints the text that the decline printed, whose SHA-256 is in the `decline` line.
    It refuses a block whose guard delay does not fit its step (`bad_response`), because it never invents a delay and never leaves the timer out.
*   **The limit of these rules.** They are rules of the command, not of the gateway or the target, which cannot see how a key file was used.
    They stop an accident, and an agent that runs as a user of its own.
    They do not stop software that runs as the approver.

**The gateway.** `fix_approve` takes `{"plan_id": <id>, "signature": <armored SSHSIG>}`, and a list of these in `plans` ("Approving several plans").
It finds the key by the signature's public key bytes, as the helper does, so no key id comes with it.
The base design's form without a signature is refused with `signature_missing`.
The gateway reads `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` at each `fix_approve` and each `scope_check`, at most 64 KiB each and not through a link.
`fix_approve` refuses, as a `refusal` line and before any target call, in this order: `stopped`, `signature_missing`, the base design's `unknown_plan`, `plan_expired` and `plan_not_pending` (also for a plan that recovery kept, with or without a block), `approvers_file_invalid`, `key_unknown` (not in `/etc/seawall/approvers`) or `signature_invalid` (over the plan's block), `key_revoked`, `key_not_yours` (the key belongs to another user), then the base design's scope and read key checks.
After these, a plan whose health checks compare the target with its state before the step reads that state ("Health types"), and `read_failed` refuses the approval when a read fails.
The refusals of the move to running, such as `plan_expired` and `executor_busy`, can come after that read.
`key_revoked` comes after the signature check, so a forged signature never shows whether a key is revoked.
`plan_show` writes no record line.
The `approval` line's `outputs` hold `key_id`, `key_fingerprint`, `block_sha256` and `signature`.
The executor's `apply` request gains `block` and `signature`, which the executor writes to the helper's standard input.
Its request `cancel` has the same fields.

**The helper.** `apply` reads its standard input [Assumption A12], until the end or 8193 bytes: the block's bytes, then the armored signature from `-----BEGIN SSH SIGNATURE-----` to `-----END SSH SIGNATURE-----` and a line feed, at most 8192 bytes in all.
`sshsig::verify` finds the key by its public key bytes, so no key id line comes with it.
Empty input is an unsigned plan, which the helper refuses with `signature_missing`, because `SIGNED_PLANS_REQUIRED` is `true`.
After the base design's argument checks, and before any other check or change, also before the state folder exists, the helper checks any other input in the order of the table.
It refuses with exit 64, the target unchanged, and one stderr line `seawall-helper: refused: <reason>`:

| Reason | When |
| --- | --- |
| `signature_missing` | A valid block with nothing after it, or empty input once signed plans are required |
| `plan_malformed` | More than 8192 bytes, first eleven lines that are not exactly the block's form, or bytes after the block that are not one armored signature (the `BEGIN` line first, the `END` line and one line feed last, neither line between) |
| `plan_mismatch` | The block's plan id, step, arguments or guard differ from the command line |
| `host_key_mismatch` | The block's `host-key` is the fingerprint of none of the target's `/etc/ssh/ssh_host_*_key.pub` files. The service of the firewall fix sees only the names with `rsa`, `ecdsa` and `ed25519` |
| `approvers_file_invalid` | As above |
| `key_unknown` | The signature's public key is none of the keys of the approvers file |
| `signature_invalid` | The namespace, the hash or the Ed25519 signature is wrong, or a hardware-key signature lacks the user-presence flag |
| `plan_expired` | The target's clock is past `not-after`, or `not-after` is more than 7 days and 5 minutes ahead |
| `recipe_mismatch` | The checksum of the helper's own recipe for the step is not the block's `recipe`. Only `apply` makes this check |
| `plan_replayed` | `/var/lib/seawall-target/<kind>/signed/<nonce>` exists. Checked under the lock. A plan id with a saved state or a loaded timer exits 3, not 64: another run, such as a copy of the same block, applied it |

`apply` computes the checksum from the recipe that it then carries out, so what the approver signed is what the helper does.
The gate of the gateway already refuses a plan for a target with another helper, so `recipe_mismatch` is the check that the target makes itself.
The gateway makes the block with the recipe of the target's family, from the `os_release` that `fix_plan` read.
The helper uses the family of its own system, so a block for the other family ends in `recipe_mismatch`.
Before this last check, `apply` exits 1 when the family of the system is not known, and the block stays unused.
`apply cancel` does not read the family.
When the family is not known, `confirm`, `reverse` and the undo timer use the recipe of the Debian family, so an undo still runs.

The helper verifies with `ed25519-dalek` (BSD-3-Clause, `verify_strict`) and `sha2`, and parses `SSHSIG` and the OpenSSH public key form in `crates/protocol`.
For a hardware key, the signed message is the SHA-256 of the key's application string, the flags byte, the counter and the SHA-256 of the `SSHSIG` data, as OpenSSH defines it.
The host keys are the files `/etc/ssh/ssh_host_*_key.pub` of any key type, read with no link on the path and at most 16 KiB each.
The unit of the firewall fix binds each path by its name, and systemd takes no pattern there.
So that service sees only the three names that `ssh-keygen -A` makes, and it refuses a plan for a host key in another file before any change.
Their fingerprint is the SHA-256 of the decoded blob, as `ssh-keygen -l` prints it.
The claim of the nonce is the first change under the lock.
Two checks come before it: the folder of the kind is not on a read-only file system, and no folder of the names is lost.
When one of them fails, `apply` exits 1 and the plan is not used.
The helper reads the clock again, since the wait for the lock can outlast the `not-after`, and does not claim an expired block (`plan_expired`).
It then creates `/var/lib/seawall-target/<kind>/signed/<nonce>` with `O_EXCL`, in a folder of mode 0700, holding the line `not-after <time>`.
`<kind>` is `ssh`, `account` or `firewall`, the kind of the step in the block, so both sends of one block use the same folder.
The file and each name on its path are on the disk before the first change.
When they cannot reach the disk, `apply` exits 1 with nothing changed, and the plan is used.
It exits 1 too when it cannot create the file, and the plan is then not used.
An existing file gives `plan_replayed`, also when its text was cut.
It then removes the files of that kind whose `not-after` passed more than a day ago, and leaves a file it cannot read.
The result of the claim counts only after the base design's refusal of a plan id with a saved state or a loaded timer, which exits 3.
For `firewall_restrict_port`, an `apply` by hand then waits for the lock of the table files ("The firewall boot unit").
It keeps the first lock during that wait and reads the clock once more after it.
It refuses a block whose `not-after` has passed by then with `plan_expired`.
The plan is used by then, so a wait that ends or a lock file that cannot be opened exits 1 with no second claim.
The service of the firewall fix has both locks before it reads the block.
So a block that expired during the wait of the service stays unused.
When the service cannot open the lock file of the table files, `apply` exits 1 after the claim too.
The precondition of the step type comes after that, so a precondition that fails leaves a used plan.
The gateway records such an `apply` as `failed` once it has read that the nonce is used, and no copy of the block can run after it.
A refusal before the lock leaves no nonce file, so the same signed plan can come again.
An `apply` that does not get the first lock, because the wait ended or the lock file cannot be opened, claims the nonce without the lock.
It exits 1, or 3 when another run claimed the nonce first.
In the service of the firewall fix, the same holds when the wait for the lock of the table files ends.

**Using up a signed plan.** `apply cancel <step type> <parameters> <plan id> [<guard delay>]` takes the same standard input as `apply`, makes the checks of the table and claims the nonce.
It leaves out the comparison of the recipe, because it carries out no recipe.
So the gateway can also use up a plan that `apply` refused with `recipe_mismatch`, and the target does not stay busy until the plan expires.
It needs neither lock, because a claim changes nothing and `O_EXCL` lets only one succeed.
It runs no program and touches no setting, saved state, timer or old nonce file.
It exits 0 when the block was unused, 64 with the reason when a check refuses it (`plan_replayed` for a used nonce), and 1 when the nonce file cannot be created or cannot reach the disk.
The fact `nonce <nonce>` then says whether the block can still change the target:

| Value | Meaning |
| --- | --- |
| `unused` | No entry of that name in the folder `signed/` of any kind |
| `held` | An entry exists, and a run holds the write lock, perhaps a run of another plan |
| `used` | An entry exists, and the lock is free |

The fact does not get the kind of the plan, so the helper looks in the folder of each kind, and one entry is enough.
A folder that cannot be read gives exit 1 when no other one has the entry, never `unused`.
A wrong entry in another kind can only make the gateway refuse or settle a plan, and never applies one.
The helper reads the entries first and the lock second.
A run that changes the target claims under the lock and holds it to its end, also while it waits for the lock of the table files.
So `used` means that the run which claimed has ended.
The other order can see the lock free before a run takes it, claims and works, and then reports that run as ended.
The read of the lock opens `/var/lib/seawall-target/.lock` read-only and tries a shared lock without waiting, so it creates and writes nothing.
The gateway uses both after an `apply` that failed or whose reply was lost, before it writes the outcome ([seawall.md](seawall.md), `fix_approve`).
It also uses both at its start, and for a `fix_settle`, before it settles a plan that the record leaves open ([seawall.md](seawall.md), "Unfinished actions").

The saved state of a signed `apply` holds the file `signature` with the lines `nonce <nonce>`, `key <key id>` and `block-sha256 <hex>`, which `confirm` and `reverse` do not read.
That of a `firewall_restrict_port` also holds the file `block`, the signed input as `apply` got it.
The plan id `signed` names the nonce folder of each kind: `apply`, `confirm` and `reverse` refuse it with exit 1 before any change, and `pending` skips it.

**Confirm and reverse** get no signature in their call.
`confirm` of a firewall fix checks the file `block` of the saved state, because the account `seawall-fix-firewall` can write that state.
It makes the checks of the table except the clock, the guard delay, the recipe and the nonce, and exits 1 when one fails.
So a key that a person removed from the target cannot keep a firewall fix.
The timer undoes the fix, or `reverse` does when an earlier `confirm` already stopped the timer.
`reverse` and the undo of the timer check no signature, because a revoked key must not stop an undo.
`confirm` and `reverse` act only on a saved state that a signed `apply` created, so their worst effect is to keep a change that an approver signed, or to undo it, which reopens a finding.
The base design's threat model already gives the executor that power through the guard.
Both build the recipe again from the saved step line, with the helper that is installed then, and compare it with nothing.
So the undo that the approver signed is the undo of the helper that applied the fix, and a helper that somebody installs later can undo it in another way.
The same holds for the undo timer.

**What it protects against.** A compromised gateway, executor, service user, write key or record can no longer change a target: they cannot apply an unsigned plan, change the arguments of a signed one, use it on another target, use it after its expiry, or use it twice.
A helper whose recipe is not the one that the approver signed refuses the plan.
When approvers read and sign the block off the tool's machine, this holds against root on the tool's machine too.
A hardware key on the tool's machine stops only the theft of the key: root there can show one plan's card and pass another block to the key, and the touch signs it.
Each change in the record names the key that signed it.

**What it does not protect against.** A stolen approver key with its passphrase, or a hardware key in an attacker's hands.
Software that runs as the approver, such as an agent in the approver's account: it can open a terminal, catch the passphrase or sign with other tools, and it can give a hardware key another plan at a touch.
Root on the tool's machine when the approver signs there: with a key file, root can read the file and the passphrase, and with a hardware key, root can pass a block of its choice to the key at each touch.
An approver who signs a plan without reading its card.
A wrong step in a merged check file: the approver signs the step that the check names.
A false finding from a compromised gateway: the approver sees and signs the finding that the gateway put into the block.
A helper binary that differs from its recipe: the checksum of the recipe covers the description of the fix, and the checksum of the binary covers the code.
Denial of service: an attacker with the executor can still undo or hold back signed changes, and the gateway can still lie about facts.
A careless enrollment by a person with root on the target.
A wrong clock on the target, which moves the expiry.
The `time` area checks the clock's sync.

**Interfaces.**

*   **`fix_plan` answer**, added fields: `"block"` (the 11-line plan block of "Approver-signed plans", each line ending in a newline) and `"block_sha256"` in the plan, and `"found_at"` beside it.
    `found_at` is the time at which the gateway made the plan, right after its check found the weakness.
    The record does not hold it.
*   **`plan_show`**, operators and approvers: `{"op":"plan_show","plan_id":"<id>"}` answers `{"ok":true,"plan_id":"<id>","target":"<name>","block":"<block>","block_sha256":"<hex>","card":{"check":"<id>","step":"<type>","words":["..."],"health":["..."],"worst_effect":"<text>"},"not_after":"<RFC 3339 UTC>","found_at":"<RFC 3339 UTC>","state":"<plan state>"}`, or `{"ok":false,"error":"unknown_plan"}`.
    `state` is the state at the time of the answer.
*   **`fix_approve`** keeps the base design's `plan_id`: `{"op":"fix_approve","plan_id":"<id>","signature":"<armored SSHSIG>"}`.
    A request without `signature` is refused with `signature_missing`.
    "Approving several plans" adds the list form.
*   **Gateway to executor**: the `apply` request gets `"block"` and `"signature"`, strings.
    The request `cancel` has the fields of `apply`, and the executor sends it as `apply cancel`.
*   **Executor to helper**: `apply` writes to the helper's standard input the block's bytes, then the armored signature from `-----BEGIN SSH SIGNATURE-----` to `-----END SSH SIGNATURE-----` and a newline, at most 8192 bytes in all.
    The helper reads until end of input or 8193 bytes.
    It refuses more, or bytes after the block that are not one armored signature, with `plan_malformed`, and a block with nothing after it with `signature_missing`.
    `crates/gateway/src/read.rs` has `run_command(session, command, stdin: Option<&[u8]>, timeout)`, which writes the bytes and then the end of input.
    The executor's `apply` and `cancel` pass the block and the signature.
    Every other call passes none, and the end of input follows the command at once.
    The executor refuses an `apply` or `cancel` request without `block` and `signature` strings, or with more than 8192 bytes of them, as `malformed_request` before any connection.
*   **Approver files**: the gateway gets the arguments `--approvers <file>` and `--approvers-revoked <file>`, both required.
    `packaging/seawall-gatewayd.service` passes `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked`.
    The range test passes the run folder's files.

**Changes to the base design's contract.** `fix_approve` needs a signature, the executor's `apply` request carries `block` and `signature`, the helper's `apply` reads a required signed plan from standard input and refuses an `apply` without one, the helper gets the form `apply cancel` and the facts `approver_keys` and `nonce`, and `helper/install.md` adds the approvers file to the install.
[docs/install.md](../install.md) adds the approvers files of the tool's machine.
The base design, `docs/agents.md` and `docs/threat-model.md` describe these changes.

### Rules of the helper

1.  **The helper reads, parses and normalises. The tool judges.** A fact prints the target's value in the fixed form that `crates/protocol` defines.
    The helper parses configuration in Rust with the parsers of `crates/protocol`, and uses a system's own tool where one gives the effective value: `sshd -T`, `systemctl show`, `findmnt`, `auditctl -l`, `modprobe -n`, `apt-config dump`, `aa-status`, `cvtsudoers`.
    It reads the running value of a kernel setting from `/proc/sys`.
    Only the value a check needs leaves the target, never a whole file.
    The parsers of most facts run in a service with no right of root, which gets the closed files, the SSH configuration and the firewall rules from three readers ([seawall.md](seawall.md), "The services of the reads").
2.  **Every argument is one of five kinds.** A key of a closed table.
    A free argument of a read-only fact, with a form that cannot name a secret: `sysctl` and `sysctl_persisted`, which refuse the two settings that hold one, `unit`, `kmod`, `limits`, and the excluded paths of `scan`, which only narrow what the walk reads.
    `sshd_option` takes any keyword of its form, and for the five keywords of rule 3 it prints only `set`, `unset` or `none`.
    A free argument of a property-gated step: `account_lock_empty`, `account_nologin`, `logfile_restrict`.
    A bounded port list of a firewall step, with the base design's rules.
    A plan id or guard delay.
    Nothing else is accepted.
3.  **No fact prints a secret, and no fact takes a free key into a file that can hold one.** A password hash, a key or a credential never leaves the target.
    The file reader takes the hashes out of `/etc/shadow` before the parsers get it.
    `accounts` prints whether a password field is empty, locked or set.
    `grub_password` prints `set` or `unset`.
    `sysctl` and `sysctl_persisted` refuse a key whose last part is `tcp_fastopen_key` or `stable_secret`: the key of TCP Fast Open and the secret behind the stable IPv6 addresses.
    `kmod` never prints the options of a module, which can hold a secret.
    `sshd_option` prints `set` in place of the value of `setenv`, `forcecommand`, `authorizedkeyscommand`, `authorizedprincipalscommand` and `subsystem`, because an environment variable or a command can hold a credential.
    `config_value` and `apt_setting` read only the keys their tables list, and no listed key holds a secret.
    `sudo_rules` prints command paths without arguments.
    `kernel_cmdline` prints only the parameters of its table.
    URLs that a fact prints have their user and password part blanked (`http://<blanked>@proxy`).
    `apt_sources` of [check_library_advisories.md](check_library_advisories.md) prints `***@` in their place, and so does `apt_sources_unsigned`.
    A path or a query of a package source can hold a token.
    So both print a path, also one in a suite or a component, only for the public archives of Debian and Ubuntu, and they never print a query or a fragment.
    Fixture tests hold secrets in every parsed file and check that none is printed.
4.  **Files are changed through a no-follow descriptor.** A step opens its object with no link on its path ("Opens with no link on the path" of "The Rust helper"), refuses anything but the expected file type, changes mode and owner with `fchmod` and `fchown` on that descriptor, and writes a new file with `O_CREAT | O_EXCL` into a folder it opened the same way, then renames it.
    The saved state records the device and inode.
    A reverse opens the same way and exits 2, leaving the `reverse-failed` marker, when the device or inode differs.
5.  **One saved state per object.** `apply` exits 1 with `busy` when another plan's saved state holds the same object.
    The object of a line edit is the whole file, so a second key of the same file waits until the first plan is reversed or confirmed and its saved state is gone.
    Reverses never meet stale state, whatever their order.
6.  **Every `apply` is signed and guarded.** It needs a valid signed plan block ("Approver-signed plans"), and a guard delay for every step type ("The lock-out guard on every step").
7.  **The target can narrow.** When `/etc/seawall-target/allow` exists, `apply` refuses with exit 64 and `not_allowed_here` any step that the file does not allow.
    The file is owned by root, mode 0644 or narrower, a regular file.
    Each line is `step <step type>`, which allows every use of the step type, or `setting <step type> <table key>`, which allows one entry.
    The table key of `config_set` and `mount_option_add` is both words, for example `setting config_set journald Storage-persistent`.
    Blank lines and lines starting with `#` are ignored.
    A gated step with a free argument is matched by its step type only.
    Any other line makes the file invalid, and `apply` then refuses every step with `allow_file_invalid`.
    `confirm` and `reverse` are never narrowed.
    Example:

    ```text
    # This web server takes kernel and SSH settings only.
    step sysctl_set
    setting sshd_set permitrootlogin-no
    setting sshd_set x11forwarding-no
    ```

### Batched reads

`seawall-helper inspect batch` takes no further word.
It reads from standard input [Assumption A12] at most 512 lines and 64 KiB, each `<fact> [<argument words>]`.
A line is the bytes up to a line feed, and the last line can leave out its line feed.
The words of a line are separated by exactly one space.
Before it reads any fact, the helper checks the input in this order.
At the first check that fails, it refuses the whole batch with exit 64 and one stderr line `seawall-helper: <reason>`:

1.  Standard input cannot be read: `the batch cannot be read`.
2.  More than 65,536 bytes: `the batch is over 65536 bytes`.
3.  Not UTF-8: `the batch is not UTF-8`.
4.  No line: `the batch is empty`.
5.  More than 512 lines: `the batch is over 512 lines`.
6.  Each line in input order, its spacing first.
    An empty line, a leading, trailing or doubled space, a tab or a carriage return gives `batch line <n>: the line is not words separated by one space`.
    The fact word `batch` gives `batch line <n>: batch cannot nest`.
    A known fact whose argument words fail the checks of a single `inspect` gives `batch line <n>: <reason>`, with the reason of the single call.
    The one exception is an unknown id, below.
    `<n>` counts from 1.

A line whose first word is no fact that the helper knows does not refuse the batch.
Its entry gets status `64`, and the batch goes on.
The same holds for an unknown id: argument words in the form of an id that the helper's table does not hold.
For `file_meta`, `glob_meta`, `kernel_cmdline`, `banner`, `mount` and `mount_persisted`, the form is one word that matches `^[a-z][a-z0-9_]{0,63}$`.
For `audit_ruleset` and `audit_ruleset_persisted`, it is one word that matches `^[a-z][a-z0-9-]{0,63}$`.
For `pam_stack`, it is one word that matches `^[a-z][a-z0-9_-]{0,63}$`.
For `apt_setting`, it is one word that matches `^[A-Za-z][A-Za-z0-9:_-]{0,63}$`.
For `config_value`, it is a file id that matches `^[a-z][a-z0-9_]{0,63}$` and a key that matches `^[A-Za-z/$][A-Za-z0-9_./$-]{0,63}$`.
Every entry of these tables has its form, so a new entry needs no new fact name.
A previous helper that has `inspect batch` still reads every fact and id it knows in a batch that holds a newer one.
The gateway gives the read of an unknown fact or id the reason `helper_too_old` ("The gate.").
A helper from before `inspect batch` refuses the whole call with exit 64 and `seawall-helper: unknown fact` and prints no entry.
The gateway then reads each fact of the batch with its own `inspect` call.
The argument forms of a fact never change, and a new form needs a new fact name.
So a previous helper never refuses a whole batch for an argument that a later helper accepts.

The helper then reads the facts in the given order and prints, for each, a header line `#seawall <index> <status> <length>` followed by `<length>` bytes and a line feed.
The index counts from 1, as the line numbers do.
The length is a decimal with no leading zero.
The status is the single call's exit code (`0`, `1` or `64`), or `skipped` for an entry not started before its deadline.
The deadline is 400 seconds for a `scan` and the entries after it, and 120 seconds for every other entry, also in a batch without a `scan`.
So slow facts before a scan leave it the 240 seconds that it can take.
A single `inspect` has the same limits: 400 seconds for `scan` and 120 for any other fact.
The deadline counts from the moment the input passed its checks.
An entry that has started runs to its end, but its calls to the other services of the reads end at the same deadline.
A program that the check service runs itself, such as `ss`, has no limit.
When it hangs, no later entry starts, and systemd ends the service at `RuntimeMaxSec=`.
The helper sends each entry before it starts the next one, so a finished entry is not lost when systemd ends the service in a later one.
For status 0, the bytes are the value of a single `inspect` without its final line feed.
For status 1 and 64, they are the single call's stderr line without its line feed.
For 64, that is `seawall-helper: unknown fact`, or `seawall-helper:` and the reason `the path id is not valid`, `the glob id is not valid`, `the PAM service is not valid`, `the file id with its key is not valid`, `the boot parameter is not valid`, `the banner id is not valid`, `the APT key is not valid`, `the audit ruleset is not valid` or `the mount id is not valid`.
A `skipped` entry has no bytes.
The batch exits 0 when it printed every header.
When stdout cannot be written, it stops with exit 1 and the stderr line `seawall-helper: cannot write batch`.
`crates/protocol/src/batch.rs` also reads the whole output back, for the gateway.

The gateway sends one batch per target and run: `helper_checksum` first, then every read of the run, fast facts before `scan`.
The `scan` is always the last read, and it has the excluded paths of the target as its argument ("The scan").
It checks the checksum line before it uses any other value, and treats a mismatch as the base design's gate refusal.
`inspect_batch` in `crates/gateway/src/read.rs` keeps the entries that arrived before the deadline, the channel timeout or a channel that closed with no exit status.
It also keeps the whole entries when the helper exits 4, because the service behind it ended before its last frame.
Each other read then fails with `helper_failed`, and the gate stops the target when the entry of `helper_checksum` is missing.
Any other exit code but 0 fails the whole batch.
For a helper from before `inspect batch`, it reads each fact alone, within the same channel timeout and deadline.
The gate of `scope_check` and the plan-time reads of the fix flow use one `inspect` call for each fact.
A batch for the plan-time reads is not built yet.
The health checks that compare the target before and after a step send one batch before the step and one after it ("Health types").
One batch is one connection to `seawall-check.socket`, so a run leaves two lines of the way in per target in the journal of `seawall-check@` instead of about 500.
The three readers and the root service of the reads leave two lines for each inner call in their own journals.

**Output limits.** Each fact has `Fact::max_output()` in `crates/protocol`, its line feed included: 4 MiB for `scan` and `package_versions`, 256 KiB for `accounts`, `groups`, `active_units`, `listening_ports`, `pam_stack` and `glob_meta`, and 64 KiB for every other fact.
A value over the limit of its fact cannot be read: exit 1 alone, status 1 in a batch, with the reason `the value has an unexpected form`.
`scan` never reaches its limit: it leaves out lines for the room of each class and ends with `incomplete output_limit` ("The scan").
`crates/gateway/src/read.rs` replaces the base design's fixed 64 KiB limit and one-line rule with the batch's sum of limits, at most 24 MiB, accepts the multi-line forms of `crates/protocol`, and uses a channel timeout of 420 seconds for a batch with `scan` and 120 seconds for one without.
In a batch without a `scan`, the helper starts no entry after 120 seconds.
The limits of a batch with `scan` end in this order: the helper at 400 seconds, the gateway at 420, the check service at 440 (`RuntimeMaxSec=`), and the front, which waits for the answer, at 450.
A single `inspect` call has 30 seconds, and one of `scan` 270.
The 120 seconds are the limit of a full `strict` run without `scan` ("Changes to the gateway's check flow").
They do not grow with `check_deadline_seconds`: that value bounds a whole target and can be an hour, and a target that hangs can then hold the run for all of it.
The earlier of the timeout and the deadline ends the batch.

### Facts

The base design's 7 facts keep their forms.
The table under "Sources and parsers" gives the Status of each new fact.
The facts `package_versions` and `apt_sources` are in [check_library_advisories.md](check_library_advisories.md).
"Free" names the form of a free argument.
"Table" names a table of `crates/protocol`.
When the family of the target has no name for the unit, the file, the folder or the PAM service that a fact reads, the helper exits 1 with `cannot read <fact>: this system has no known name for <id>`, before it opens the file or asks systemd.
So a name that the target does not have never reads as `absent` or `not-found`.
A fact whose program has no path in the family keeps its own reason, such as `dpkg-query failed`, and the program never starts.
On the Red Hat family, `unit` answers only a name of that family in `names.rs`, because systemd says `not-found` for every other one.
When the family is not known, `unit` answers only the names that both families share.

| Fact | Argument | Prints |
| --- | --- | --- |
| `sshd_option` | Free: `^[a-z][a-z0-9]{1,40}$` | The keyword's value in `sshd -T`, one value per line in its order when it prints several lines, or `unset` when it prints none. For the five keywords of rule 3 of "Rules of the helper": `set`, `unset` or `none`. An output of `sshd -T` with no `port` line, a line of the keyword with no value, and, for every keyword but these five, a value that is the word `unset`, `absent` or `not-found` cannot be read. The word `none` cannot be read for `allowusers`, `allowgroups`, `denyusers` and `denygroups`, where it is a name |
| `sshd_host_keys` | None | `absent`, or one line `<path> <type> <mode> <owner> <group>` for each file that a `hostkey` line of `sshd -T` names, sorted by the path, no path twice ("File metadata"). `sshd -T` lists the default keys also when they do not exist, so a missing file is left out, and so is the `(null)` of `HostKey none`. An output with no `port` line, or with another value that does not start with `/`, cannot be read |
| `sshd_match_keywords` | None | The keywords that a `Match` block of `sshd_config` or its `Include` files sets, in lower case, one per line, sorted, each once, or `none`. An old name gives the name of newer OpenSSH releases, on every release: `challengeresponseauthentication` and `skeyauthentication` give `kbdinteractiveauthentication`, `pubkeyacceptedkeytypes` gives `pubkeyacceptedalgorithms`, and `hostbasedacceptedkeytypes` gives `hostbasedacceptedalgorithms`. `sshd -T` of Ubuntu 20.04 and Debian 11 still prints the old names of the last two, so `sshd_option` gives `unset` for their new names there. An `Include` inside a `Match` block cannot be read, and nor can files that include each other too often or too deeply |
| `sysctl` | Free: `^[a-z0-9_]+(\.[a-z0-9_-]+){1,6}$`, with a last part that is not `tcp_fastopen_key` or `stable_secret` | The running value on one line, each run of blanks as one space, `empty` for a value with no text, or `absent` when `/proc/sys` has no such file. Any other failure, such as a setting that can only be written, cannot be read |
| `sysctl_persisted` | Same | The value that `systemd-sysctl` sets at boot from the `*.conf` files of the `sysctl.d` folders, in the form of `sysctl`, or `unset` ("Kernel and boot values") |
| `config_value` | Table `config_keys`: a file id and one of that file's keys, two argument words | The effective value of the key in that file, its drop-ins and the files it includes, on one line of at most 4096 bytes, or `unset` |
| `pam_stack` | Table `pam_services`: `common-auth`, `common-password`, `login`, `su` | The effective stack after `@include` and `include` and `substack` are expanded: one rule per line, `<type> <control> <module> <arguments>`, always four fields, with `-` for a rule with no argument. `absent` when the service has no file, `none` when it has no rule |
| `parts` | None | One line for each part of Seawall on the target, `<part> <installed, partly or absent>`, in the order of `PARTS` in `crates/protocol` ([seawall.md](seawall.md), "Closed lists") |
| `sudo_defaults` | None | The `Defaults` settings, one `<name> <value> <scope>` per line, sorted, with `-` as the value of a flag, or `none` ("Sudo values") |
| `sudo_rules` | None | One line per command of each rule: file, user list, run-as, tags, and the command path without its arguments, or `none` ("Sudo values") |
| `accounts` | None | One line per account: 1 name, 2 UID, 3 GID, 4 shell, 5 `empty`, `locked`, `set` or `in-passwd`, 6 to 10 the aging fields minimum, maximum, warning, inactive, expiry (`-1` for an empty field, as `passwd -S` prints it), 11 `last_change_future`, 12 `gid_known`, 13 `home_mode` (four octal digits, `absent`, `closed` when the home folder is in a folder that the check service cannot open, or `unreadable` when the helper cannot stat it for another reason), 14 `system` (UID below `UID_MIN`), 15 `home_owned` (`yes` when the home folder's owner is the account's UID, else `root` when it is UID 0, `no` for any other owner, or `-` when field 13 has no mode). Never a hash |
| `groups` | None | One line per group: name, GID, members separated by commas, or `-` |
| `shells` | None | The path of each line of `/etc/shells`, comments left out, or `none` |
| `root_path` | None | One line per folder of `ENV_SUPATH` in `/etc/login.defs` and of `PATH` in `/etc/environment`, each folder once: 1 the folder, 2 its type after links, `absent` or `relative`, 3 mode, 4 owner, 5 group. Fields 3 to 5 are `-` for `relative`. The read goes from `/` to the folder, and through each link to the place that it names. Fields 3 to 5 are those of the first folder on the way that has another owner than `root`, or that its group or others can write to, because its user can replace what comes after it. Without one, they are those of the folder itself, or of the nearest folder above an entry that is absent or a file. An empty element is `.`, which is `relative`. Links are followed, because `/bin` and `/sbin` are links with mode 0777. Id 0 is always `root`, and no other id is. With no `ENV_SUPATH`, the built-in folders of `su` and `login` on Debian 13 and Ubuntu 24.04 take its place: `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`. When the last `ENV_SUPATH` is the name alone, with no value, the line `.` comes first and the folders without that entry follow. A `PATH` in `/etc/environment` replaces the empty one for a login through `su`, and `.` is then about `login.defs` alone. It stays listed, because the entry takes effect as soon as that `PATH` goes away |
| `shell_settings` | None | Always three lines: `umask_system <value> -`, `umask_root <value> -` and `tmout <value> <readonly or not-readonly>`. The value is `unset` when no file sets it. A static read of the files of root's login bash. It evaluates no shell code and knows a closed list of lines: a plain `umask` or `TMOUT`, a plain source command, an assignment to a variable of a fixed list, a few commands that change neither value, and the commands of the files that Debian and Ubuntu ship, word for word. The variables are a list of what a line can set, because bash gives a meaning of its own to more names than a list of refused ones can hold: an assignment to `RANDOM` runs its text as arithmetic. The read also ends where a known line depends on something that it does not read: an alias before a file of `bash-completion` or `byobu` (in `/etc/profile.d` in either order, because the language of the login decides it), `/etc/byobu/autolaunch`, a folder before those of `PATH` when a shipped line then runs `run-parts`, `dircolors` or `lesspipe`, and an environment that can be too large for `run-parts`. A folder and the null device count as an empty file, because bash goes on after them, and any other path that is no regular file is skipped only after a test with `-f`. When a shipped line sources `bash-completion` and the package is there, the read goes on to the regular files of `/etc/bash_completion.d` and `/usr/etc/bash_completion.d`, without the names that every supported version of `bash-completion` skips. The SHA-256 of the whole file decides whether it is one that a package ships, from the list `completion_files.txt` of `crates/protocol`, and those change neither value. Any other file with a command ends the fact at its first command, also a plain `umask`, because the language of the login decides the order of the files. At any other line the fact exits 1 with `cannot tell: <file> line <number>`, and the check is `check_failed` with `cannot_tell`. The fact ends as a whole, so one unknown line ends both `accounts-root-umask` and `accounts-shell-timeout`. The helper of the previous release prints `other` for a value that it cannot tell. A generated test compares the read with bash 5.0 to 5.3, and it must never give a value that bash does not end with. Nothing is run |
| `file_meta` | Table `paths` | `absent`, or `<type> <mode> <owner> <group>`, mode in four octal digits, from `lstat` ("File metadata") |
| `glob_meta` | Table `globs` | `absent` when nothing matches, or one line `<path> <type> <mode> <owner> <group>` per match of the entry's patterns, sorted by the path, no path twice ("File metadata") |
| `scan` | 0 to 16 excluded paths, each `^/[A-Za-z0-9._/-]{1,200}$` without `..` | Per class: the lines, the count and the SHA-256, then the left-out mounts with their count, then `complete` or `incomplete <reason>`: `deadline`, `unreadable` or `output_limit` ("The scan") |
| `mount` | Table `mounts` | `not-separate`, or `<fstype> <options>` of the mount at that exact point, the last one when several cover it ("Mount options") |
| `mount_persisted` | Table `mounts` | The options of the next boot, or `none`: from the mount unit with its drop-ins, and for `/dev/shm` from `/etc/fstab` ("Mount options") |
| `unit` | Free: `^[A-Za-z0-9@._:-]{1,128}\.(service\|socket\|timer\|mount\|path\|target)$`, with no `@` right before the suffix: `systemctl show` refuses a template with no instance, such as `getty@.service` | `not-found` for an inactive unit that systemd does not find, or `<unit file state> <active state>`, with `-` for a unit with no unit file. A unit whose file was deleted while it runs is `- active`, never `not-found`. An alias gives the state of its target |
| `active_units` | None | One line per loaded service unit that is `active`, `reloading`, `refreshing`, `activating` or `failed`: name, service type, active state, sub-state, `NRestarts`, sorted by the bytes of the name. The type is `-` for a unit that has none, such as a running service whose file was deleted. A service that reloads or refreshes still runs, so it is listed. A `deactivating` service is stopping and a service in `maintenance` is stopped, so both are left out, as an `inactive` one is. So are the instances of the services of the way in, whose names hold only numbers, unless one has failed: the call that reads the fact is one of them, and `units_unchanged` does not find it again after the step. A list with no service cannot be read: the helper takes it as an output that it cannot use, never as a clean value |
| `listening_ports` | None | One line per listening TCP or UDP socket, each line once, sorted field by field, or `none`: protocol, port, `local` or `non-local`, the unit that opened the socket, such as `ssh.service` or `ssh.socket`, or `-` for an unknown one, and `ruled` (`yes` when accept rules of the running ruleset name the port for each address family that the socket serves, else `no`). "Firewall values" defines the last two |
| `firewall_input` | None | `<manager> <policy> <loopback_guard> <ssh_limit>`: manager `none`, `ufw`, `firewalld`, `nftables` or `mixed`. Policy `drop` when every address family has an input base chain with policy drop that no broad accept opens, else `accept`, and `accept` when unsure. `loopback_guard` `yes` when loopback addresses from other interfaces are dropped, else `no`. `ssh_limit` `yes` when ufw rate-limits every new connection to port 22, else `no`. "Firewall values" defines each |
| `seawall_tables` | None | One line per Seawall firewall file in `/etc/seawall-target/nftables/`: its table name and `loaded` or `missing` in the running ruleset, sorted, or `none` |
| `kmod` | Free: `^[a-z0-9_-]{1,56}$` | `<loaded or not-loaded> <loadable, disabled or absent>` ("Kernel and boot values") |
| `audit_status` | None | `not-installed`, or `<enabled flag> <failure flag> <backlog limit>` |
| `audit_ruleset` | Table `audit_rulesets` | `complete` or `missing <n>`: the loaded rules from `auditctl -l`, normalised and with keys left out, against the table's rules for the architecture that the helper is built for ("Audit rules") |
| `audit_ruleset_persisted` | Table `audit_rulesets` | The same against the rules that `augenrules` loads at boot, from `/etc/audit/rules.d/*.rules` ("Audit rules") |
| `time_sync` | None | `ntp=<yes or no> synced=<yes or no> local_rtc=<yes or no>` |
| `kernel_release` | None | The running kernel release, from the `uname` system call: 1 to 64 of letters, digits, `.`, `+`, `_`, `~` and `-` |
| `apparmor` | None | `disabled`, or `enabled <profiles in enforce> <in complain> <unconfined processes with a profile>` ("Kernel and boot values") |
| `kernel_cmdline` | Table `cmdline_params`: `apparmor`, `audit`, `audit_backlog_limit`, `security` | The value of the parameter's last use in `/proc/cmdline`, `present` without a value or with an empty one, or `absent`. The line is read as the kernel reads it: `-` and `_` in a name are equal, double quotes group a value, and what follows `--` is not the kernel's |
| `grub_password` | None | `set` or `unset` ("Kernel and boot values") |
| `banner` | Table `banners`: `issue`, `issue_net`, `motd` | `absent`, `os-info` or `no-os-info` ("Kernel and boot values") |
| `limits` | Free: `^[a-z]{2,16}$` | The hard limit of the item for `*` from `limits.conf` and `limits.d`: a whole number, `unlimited`, or `unset`. A negative `maxlogins` or `maxsyslogins` is `unlimited` |
| `apt_setting` | Table `apt_keys`: `APT::Get::AllowUnauthenticated`, `APT::Periodic::Enable`, `APT::Periodic::Unattended-Upgrade`, `Acquire::AllowInsecureRepositories`, `Unattended-Upgrade::Remove-Unused-Dependencies` | `true` or `false` for a key that APT reads as a yes or a no, a whole number or a word of letters for `APT::Periodic::Enable`, the text of `APT::Periodic::Unattended-Upgrade`, or `unset` ("Kernel and boot values") |
| `apt_sources_unsigned` | None | `none`, or one line `<option> <type> <URI> <suite> <components>` for each enabled package source with the option `trusted` or `allow-insecure` set to yes ("Kernel and boot values") |
| `approver_keys` | None | `<key id> <SHA256 fingerprint>` per key of `/etc/seawall-target/approvers`, `none`, or `invalid <reason>` ("Approver-signed plans") |
| `nonce` | The nonce of a plan block: 32 lower-case hex digits | `unused`, `held` or `used` ("Approver-signed plans") |

That is 40 new facts here and 2 in the advisories document: 49 with the base design's 7.
[check_library_catalogue.md](check_library_catalogue.md) names the facts that each check reads.

**Declared facts.** The closed list can also have facts that the helper does not read yet, each marked in its own file.
It has none now.
`Fact::from_name` does not give a declared fact, so every part that takes a fact by its name refuses it as an unknown one: the helper with `unknown fact` and exit 64, or status 64 in a batch, the gateway with `invalid_fact`, and the loaders of the area files and of the plants.
The mark changes in the same change that adds the read.

`config_files` holds, for each file id, the main path, the drop-in folders if any, the parser and, for a systemd file, the section.
Each program has its own parser, because each has its own comments, quotes and order of files.
The file ids: `login_defs`, `useradd_defaults`, `pwquality`, `faillock`, `journald`, `coredump`, `timesyncd`, `chrony`, `auditd`, `rsyslog`, `grub_defaults`, `limits`, `ssh_client` (first value wins, as `ssh` reads it), `aide` and `journal_upload`.
`config_keys` lists the readable keys of each file: the pairs that the catalogue reads, and no other.
The helper checks the file id and the key as a pair, and refuses a pair that is not in the table with exit 64.
`grub_defaults` and `limits` have no readable key, and the fact `limits` takes its paths from its entry.
A key that can hold a secret, such as an `rsyslog` action password, is never in the table.

How `config_value` reads a file:

*   **Missing and unreadable files.** A main file that does not exist counts as empty.
    A key is then `unset` when no drop-in sets it either.
    Any other error, a folder in the place of a file, and a drop-in that disappears before the read exit 1.
    So does a value that the program itself refuses.
*   **Order.** The last value wins, except in `ssh_client`, where the first one does.
    For `pwquality`, the main file is read after its drop-ins and beats them.
    A systemd file (`journald`, `coredump`, `timesyncd`, `journal_upload`) is read like `systemd-analyze cat-config`: the main file is the first that exists in `/etc/systemd`, `/run/systemd`, `/usr/local/lib/systemd` and `/usr/lib/systemd`.
    The drop-ins of the four folders follow in file-name order, and the first folder with a name hides that name in the later ones.
    A link to `/dev/null` is an empty file that still hides.
*   **Values.** A value is printed as the file has it, except where two spellings mean the same to the program.
    A systemd switch prints `yes` or `no`, a word of `auditd` prints in lower case, but the path of its `log_file` prints as it is, `unlock_time = never` prints `0`, and a number prints in its shortest form.
    A `UMASK` that starts with `0` prints as three octal digits, so `0027` is `027`.
    A flag, such as `audit` of `faillock`, prints `present`.
    Of a URL, the scheme, the host and the port print.
    The user, the password, the path and the query can hold a secret and print as `<blanked>`.
    If a `/`, `?` or `#` stands between the scheme and the last `@`, the parser cannot tell the host from a secret.
    Such a URL prints no host, only the scheme and `<blanked>`.
*   **Empty values.** The result is what the program does with the line.
    It ignores the line and an earlier value stays (`Storage`, `ForwardToSyslog` and the numbers of `faillock`), it goes back to its default (`yes` for `Compress`, `unset` for `NTP`, `URL`, `INACTIVE` and a `login_defs` value of `""`), or it refuses the file (exit 1 for the numbers of `pwquality` and for each key of `auditd`, `chrony`, `ssh_client` and `$FileCreateMode`).
*   **`chrony`.** `server` is the names of the `server`, `pool` and `peer` lines, sorted, with one space between.
    `maxpoll` is the greatest of the source lines, where a line that sets none counts as 10.
    A `minpoll` above the `maxpoll` of its line, or above that 10, takes its place, as in chrony.
    The value is `unset` when no line sets `maxpoll` or such a `minpoll`.
    `include`, `confdir` and `sourcedir` are followed.
*   **`timesyncd`.** `NTP` is the words of all its lines, and an empty line starts again.
*   **`ssh_client`.** Only a value outside every block, in `Host *` or in `Match all` counts.
    A `+`, `^` or `-` before a list changes the default list of `ssh`, for which the word `default` stands: `+a,b` prints `default,a,b`, `^a,b` prints `a,b,default` and `-a,b` prints `default,-a,-b`.
    So `list_has_any` finds what a line adds and not what it removes.
*   **`auditd`.** The parser reads the lines of `auditd.conf` and of the plugin files by the same rules as auditd.
    Only blanks are between the words of a line.
    A tab or a carriage return is part of a word.
    A line of more than 158 bytes does not count, and neither does a last line without a line feed.
    After a NUL, auditd does not see the line feed, so that line and the next one do not count.
    When a key has more than one line, the last one counts.
    auditd does not start with an unknown key or with a value that it refuses.
    Such a line in `auditd.conf` is an error, whichever key the check asks for.
    auditd also does not start when `flush` is `incremental` or `incremental_async` and `freq` is 0 or not set.
    This is an error too.
    The same holds when `space_left` is a number above 0 and not above the number of `admin_space_left`.
    It also holds when `name_format` is `user` and no line sets `name`.
    When `space_left` is 0 or not set, the parser gives that value, because a check has a finding for it.
    The packages of Ubuntu ignore the values of the `tcp_` keys.
    The parser refuses the values that auditd refuses on Debian.
    The parser does not know whether a program, a group or a folder that `auditd.conf` names is on the server.
    `write_logs` is `no` or `sent` when auditd writes no file, which `log_format = nolog` also means.
    It is `sent` when a file in `plugin_dir` is `active` and names a program, because auditd still gives each event to its plugins.
    auditd skips a plugin file with a line or a value that it refuses, and one whose name starts with a dot or has two dots, and so does the parser.
    The values are `out` for `direction`, `always` or `builtin` for `type`, `binary` or `string` for `format`, and for `path` a program whose folder has at least 4 characters.
    auditd 3.0 starts a plugin of the type `builtin` only with the path `builtin_af_unix`, and later versions start more, so the parser counts only that one.
    Whether the program exists, and where it sends the records, is not known.
    Without a file, auditd does not use its settings for the disk, so `log_file`, `max_log_file_action` and the keys of `space_left`, `admin_space_left`, `disk_full` and `disk_error` are `unused`.
    `max_log_file` and `num_logs` stay numbers.
*   **`aide`.** A path is `present` when a selection line names exactly it, with or without a final `$`.
    A selection line inside an `@@if` block does not count.
    `@@x_include` runs a file that its owner can execute.
    The helper does not run it and skips it.
    Any other included file is read, also one that starts with `#!`.
    A line that starts with `!/` or `-/` is an exclusion.
    `aide` drops a path when the expression of an exclusion matches it, from the start and with no end, wherever the line stands.
    A `-/` line that matches a folder above the path drops it too.
    A `!/` line that matches only a folder above it does so in the releases 0.17 and 0.18, and no longer in 0.19.1, which still reads the files in the folder.
    A `!/` line that matches only the root folder drops nothing in any of them.
    So the helper asks `dpkg-query` for the version of the package `aide` when `aide.conf` exists.
    A version before 0.19.1, and one that is not known, counts as an old release.
    So the value is `unset` when an exclusion can match, also inside a condition and whatever file type the line is limited to.
    The parser reads an expression as one that matches at least what `aide` matches: a group is any text, a count in braces is any number of times, and a class with `[:name:]` or an escaped letter is any character.
    An expression with a `|` outside a group, a form such as `(?i)`, an escaped letter or digit outside a group and a class, or a bracket that does not close can match everything.
    So can one of more than 16 KiB after its variables are replaced, and every one after 1 MiB of such text in all files together.
    The parser follows `@@define` and `@@undef` through the includes, and a value is fixed at its `@@define`.
    A variable with no value, or with a value that depends on a condition, is any text, but not a `|` that ends the expression before it.
    One that `@@ifndef` or `@@if not defined` gives a default has that default, as the packaged files write `RUN`, although a program or the command line of `aide` can set it first.
    An include inside a condition or with a path prefix can hold an exclusion, so it makes the value `unset`.
    The output of a program that `aide` runs is not seen, so an exclusion or a variable in it does not count.
    More than 64 conditions inside each other exit 1.
*   **`rsyslog`.** The input keys `input_imtcp`, `input_imudp`, `input_imptcp`, `input_imrelp`, `input_imgssapi`, `input_imdtls` and `input_imczmq` and the key `action_forward` are `present` or `unset`, never the arguments.
    The input keys name each module in the packages of the four releases that listens on the network.
    Modules that fetch from a broker, such as `imkafka`, and modules that no package of the four releases holds, such as `imhttp`, have no key.
    An `input()` object of the module counts as an input, with any argument, also when `config.enabled` turns it off.
    So do the directives `$InputTCPServerRun`, `$UDPServerRun`, `$InputPTCPServerRun`, `$InputRELPServerRun` and `$InputGSSServerRun`.
    An `imptcp` input with a `path` listens on a Unix socket only, so it does not count.
    An `imczmq` input counts also when its socket connects out, because it still takes logs from the network.
    Loading the module alone does not count, because `rsyslog` then listens nowhere.
    An `action(type="omfwd")` whose `config.enabled` is missing or `on` and a legacy action `@host` or `@@host` count as forwarding for `action_forward`.
    So do an `action(type="omrelp")` by the same rule and a legacy action `:omrelp:host`, in exact letters and without options in brackets.
    The fact does not read whether a line loads the module `omrelp`, without which `rsyslog` drops the action.
    The parser follows the lexer of `rsyslog`: a `/*` or a `#` inside a directive or a legacy action, such as `$IncludeConfig /etc/rsyslog.d/*.conf`, starts no comment.
    A line that ends in `\` goes on in the next one, and an empty or blank line ends it.
    A line of more than 10238 bytes exits 1, because `rsyslog` splits it.
    A `config.enabled` of `omfwd` or `omrelp` in backticks makes `action_forward` exit 1, unless another action of either module forwards, because its value is not in the files.
    An `include` with `text=` or with a file name in backticks exits 1.
*   **`$FileCreateMode`.** The fact is the bitwise OR of every mode that `rsyslog` can create a log file with, as four octal digits, or `unset` when there is none.
    A `$FileCreateMode` line holds for the legacy file actions after it, until another such line or a `$ResetConfigVariables` takes its place.
    Its mode is part of the OR only when a legacy file action uses it, so a line that no action uses, such as on a server with remote actions only, adds nothing.
    The default 0644 is part of the OR when a legacy file action stands where no line holds.
    An `action(type="omfile")` never takes the directive for its first file.
    Its mode is its own `fileCreateMode`, or else that of the first `module(load="builtin:omfile")` before it, or else 0644.
    `rsyslog` ignores a later line for this module, so only the first one counts, also one that gives no mode.
    A `config.enabled` that is not `on` leaves out the action or the module line, and an action whose `config.enabled` is in backticks counts as on.
    The file that follows a rotation by size gets the mode that the directive has at the end of the configuration, or 0644 when none holds there, whatever the action says.
    So the mode at the end is part of the OR, whatever it is, when an `omfile` action has `rotation.sizeLimit` or a legacy action writes to an output channel (`:omfile:$name`).
    A directive that is not `0` and three octal digits exits 1, for every key of `rsyslog`, also when no action uses it.
    A `fileCreateMode` that applies to an action exits 1 for this key only when it is not `0` and three or four octal digits, or when it is in backticks.
    So does an action that takes its mode from a module line whose `load` or `config.enabled` is in backticks.
    A module line whose `load` is in backticks and that gives no mode can be the first one for `builtin:omfile`, so an action that takes a mode other than 0644 from a later line exits 1 too.
    Such an error also hides a wide mode that the other lines give, so the check is then `check_failed` and never `clean`.
    The fact does not read `$Umask`, the `fileCreateMode` of an `omprog` action or the mode of existing files, and an action that writes to a device counts as a file action.
*   **Includes.** Includes nest at most 16 deep, over at most 1024 files.
    A pattern that matches nothing adds no file.
    A folder on the way of a pattern that cannot be read exits 1, also one below the first wildcard, so it never looks like a pattern that matches nothing.
    A path that goes on through a link to itself that a wildcard finds has no match for `ssh_client` and `rsyslog`, as in the programs.
    For `chrony` it exits 1, because chrony 4.2 stops there, although the later releases skip it.
    A link to itself that is the last name of a match is a file that cannot be read, which exits 1.
    The `Include` lines of `sshd_config` follow the rules of `ssh_client` for a folder that cannot be read and for a link to itself.
    A missing file or folder is what the program makes of it: no file for `ssh_client`, for a `confdir` or `sourcedir` of `chrony`, for the folder of an `rsyslog` pattern and for an `rsyslog` include with `mode="optional"`, and exit 1 for every other include.
    An include with a relative path exits 1, except for `ssh_client`, which starts it at `/etc/ssh`.
    So does a pattern with a `\` or a character class such as `[[:alpha:]]`.

How `pam_stack` reads a service: the helper looks for a service, an `include` and a `substack` in `/etc/pam.d`, then in `/usr/lib/pam.d`, and for an `@include` in `/etc/pam.d` only, as `libpam` does.
The type prints in lower case without its `-`.
A bracketed control prints as its pairs with commas between them and no blanks, as in `[success=1,default=ignore]`.
A jump count prints as the file has it and is not counted again after the expansion.
A missing include, a target with a `/`, a chain of more than 16 files, more than 4096 rules and a rule that PAM cannot use exit 1, so the helper never prints a stack that PAM does not run.

The arguments of a PAM module are free text and can hold a password.
So the fourth field holds only the arguments of the table `PAM_ARGUMENTS`, in their order, with a comma between them: flags such as `nullok`, numbers such as `remember=5`, and `group=`.
Any other argument prints as `<blanked>`, with its name.
An argument that holds a comma or a blank is blanked too, except a word or a number that prints as the module reads it, so `word_present`, `word_missing`, `list_has_any` and `word_int_above` find an argument at any place in the field.
For `pam_unix.so`, a word that starts with `nullok` or with a hash word prints as that word, because the module compares only those letters: `nullok_secure` prints `nullok`, and `desX` prints `des`.
The hash words are `md5`, `bigcrypt`, `sha256`, `sha512`, `blowfish`, `des`, `gost_yescrypt` and `yescrypt`.
For `deny`, `unlock_time` and `fail_interval` of `pam_faillock.so`, the number that the module reads prints: the one at the start of the value, after white space, whatever follows it.
So `fail_interval=60s` prints `fail_interval=60`.
`unlock_time=never` prints `unlock_time=0`, as in `faillock.conf`.
A value with no number prints as `<blanked>`, because the module then keeps the earlier value.
For `remember`, `minlen` and `rounds` of `pam_unix.so`, the number at the start of the value prints too, so `remember=5x` prints `remember=5`.
The module of linux-pam 1.4.0, 1.5.2 and 1.5.3 reads a value with no number as 0 and keeps the low 32 bits of a longer number.
So `remember=x` prints `remember=0`, and `remember=4294967298` prints `remember=2`.
Version 1.7.0, which Debian 13 has, refuses these three values.
They print the same there, because the parser does not know the version.
So a check can find a value that this version does not use, and it never misses one that it uses.

`limits` reads `/etc/security/limits.conf`, then the `*.conf` files of `/etc/security/limits.d` by name, and the last line for `*` wins.
A line for a user or a group does not count.
`pam_limits` counts the logins only for a `maxlogins` or `maxsyslogins` above 0 and refuses each login for 0, so a negative number of these two prints `unlimited`.

**File metadata.** The values of `file_meta`, `glob_meta` and `sshd_host_keys` have these rules:

*   **Type.** `file`, `directory`, `link`, `fifo`, `socket`, `char-device`, `block-device` or `unknown`.
    The last name of a path is never followed, so a link prints as `link` with mode `0777`.
    Links in the folders above it are followed.
    `/bin`, `/sbin`, `/lib` and `/lib64` of the tables print as links on each release of the range.
*   **Mode.** `st_mode & 0o7777`, so setuid, setgid and sticky are in the first digit.
*   **Owner and group.** The name that `getent` gives for the id, asked once per id and fact read.
    An id that `getent` reports as unknown (exit 2) prints as its number.
    Any other failure of `getent`, or a line of another form, makes the fact unreadable.
*   **One word per field.** Each byte of a path or a name outside `!` to `~`, and the backslash, prints as a backslash and three octal digits, such as `\040` for a space.
    So a file name cannot forge a field or a line.
    The bytes of a path are escaped as they are, so two paths never print alike.
    The output of `getent` is read as text first, so bytes of an owner or group name that are not valid UTF-8 print as `\357\277\275`, the escape of U+FFFD.
    Two names that differ only in such bytes print alike.
*   **Errors.** A path that does not exist, or that goes through a file, is `absent` or no match.
    So is a path of `glob_meta` that goes through a link to itself that a wildcard finds.
    Any other error of `lstat` or of listing a folder makes the fact unreadable, so a path that cannot be read never prints as `absent`.
    A match that is gone before its `lstat` is left out.
*   **Patterns.** `*` does not match a name that starts with `.`.

The comparisons `equals`, `not_equals`, `in`, `not_in`, `any_line` and `no_line` fit all three facts, and `has_line` and `lacks_line` fit `glob_meta` and `sshd_host_keys`.
The fields of `file_meta` are the type, the mode, the owner and the group.
`glob_meta` and `sshd_host_keys` have the path as field 1 before them.
The value `absent` has no fields.
All field comparisons of one `any_line` must match one line, so a check reads the mode, the owner and the group in reads of their own.
A link always has the mode `0777`, so a check that covers `/bin`, `/sbin`, `/lib` or `/lib64` leaves out the mode of these paths while they are links.

**Sudo values.** `sudo_defaults` and `sudo_rules` print `none` or lines of fields with one blank between them.
A word has the escapes of "File metadata": each byte outside `!` to `~`, and the backslash, prints as a backslash and three octal digits.
In a list, a comma inside a member prints as `\054`.
So a name or a path never splits a field or a list.
A byte that is not valid UTF-8 prints as its own escape, such as `\377`, so two rules that differ only in such a byte are two lines.

A line of `sudo_defaults` has three fields, and the lines are sorted:

1.  The name of the setting, with `!` in front when it is negated (`!use_pty`).
2.  `-` for a flag or a negated setting, `set` for a setting with a value.
    The value itself only for the names of the table `SUDO_DEFAULT_VALUES`, `logfile` and `timestamp_timeout`, because `env_keep`, `passprompt` and others are free text that can hold a secret.
    A `logfile` that is no absolute path, or that has 4096 bytes or more, is `set` too, because sudo refuses it.
    `timestamp_timeout` is a whole number, rounded away from zero (`15.5` is `16`, `-0.5` is `-1`), and any text that is not a decimal number is `set`.
3.  The scope: `all`, `user`, `host`, `runas` or `command`, from `Defaults`, `Defaults:`, `Defaults@`, `Defaults>` and `Defaults!`.
    A check for a setting that must hold for everyone also asks for `all`.
    The names that an entry binds are not printed.

sudo applies the entries of `all`, `host`, `user` and `runas` in the order of the files, and the last one that matches wins.
After them it applies those of `command`.
sudo skips an entry whose form it does not take, and the earlier one stays in force.
`cvtsudoers` prints such an entry like any other.
So `sudo_defaults` leaves out an entry only when a later one of the same setting replaces it for sure.
The later entry has the same scope and the same list, or it has the scope `all` and the earlier one `host`, `user` or `runas`.
Two lists are the same when `cvtsudoers` prints the same text for them.
The later entry also has a form that every supported sudo takes:

| Setting | Forms that replace an earlier entry |
| --- | --- |
| `authenticate`, `use_pty` | Bare or negated, with no value |
| `exempt_group` | Negated, or `=` with a value |
| `logfile` | Negated, or `=` with an absolute path of less than 4096 bytes |
| `timestamp_timeout` | Negated, or `=` with a decimal number whose seconds fit in 64 bits |

These are the settings that a check reads.
Every other entry is printed: one of another setting, one with `+=` or `-=`, and one whose list has another text, because two lists can overlap in part.
So `Defaults:guest,bob !use_pty` before `Defaults:guest use_pty` still shows, and it holds for `bob`.
`Defaults:guest !authenticate` before `Defaults:guest authenticate=foo` still shows too, and it is in force.

A line of `sudo_rules` has five fields, and the lines are in the order that sudo reads them.
Of identical lines only the last stays, because the last match wins:

1.  The file: `/etc/sudoers.d/<name>` when that drop-in gives the rule, itself or through a file that it includes, else `/etc/sudoers`, also for a rule from any other included file.
2.  The user list, aliases expanded, with commas between the members and `!` kept.
    `%!sudo` is a member of a negated alias: everyone outside the group `sudo`.
3.  The run-as part: `<users>`, `<users>:<groups>`, `:<groups>`, `()` for an empty one, which allows only the users themselves, or `-` for none, which means the default run-as user: root, unless the setting `runas_default` names another user.
    Inside a name, a parenthesis and a colon print as `\050`, `\051` and `\072` here.
4.  The tags in force for the command, with commas between them (`NOPASSWD,SETENV`), or `-`.
    `!authenticate` is a setting and no tag, so it is in `sudo_defaults`.
5.  The command without its digest and arguments: `ALL`, a path, a `^...$` pattern, `sudoedit`, `list` or the name of an undefined alias, with `!` kept.

Hosts and options such as `NOTAFTER=` are left out, so a rule for another host or an expired rule still shows.
Seawall installs no sudo rule, and the helper leaves none out.
The rules of `/etc/sudoers.d/seawall` that an earlier version installed show like any other rule, until a person removes the file.
The helper reads the sudoers files itself and gives `cvtsudoers` one text on its standard input, with the text of each included file in the place of its include line.
It replaces an include line only in the plain form: the word, blanks, and an absolute path to `/etc/sudoers.d` or to a file directly in it.
Every other include line, an included file that cannot be read, and files that include each other without an end make both facts unreadable.
A link to nothing in an open `/etc/sudoers.d` is no file, as for sudo.

`cvtsudoers` prints nothing when any sudoers file has a syntax error.
The fact then cannot be read, and neither can it when the output has a form that the parser does not know.
A rule is never skipped.

**Sources and parsers.** Each fact has its record in `crates/protocol/src/facts/`.
Each new fact has a parser module in `crates/protocol/src/parse/` with fixtures in `crates/protocol/tests/fixtures/<module>/`, taken from both range images and with secrets added:

| Facts | Source on the target | Module | Status |
| --- | --- | --- | --- |
| `approver_keys` | `/etc/seawall-target/approvers` | `approvers` | built |
| `nonce` | The folders `/var/lib/seawall-target/<kind>/signed/` and the lock file `/var/lib/seawall-target/.lock` | None: the helper parses no text | built |
| `parts` | `lstat` of the unit files of each socket in `/etc/systemd/system` and of its link in `sockets.target.wants` | None: the helper looks at the paths only | built |
| `pending` | The names in `/var/lib/seawall-pending/<kind>/`, whether `/var/lib/seawall-target/<kind>` exists when that folder is missing, and `systemctl list-units` of the reverse timers | None: the helper checks each plan id | built |
| `sshd_option`, `sshd_match_keywords` | `sshd -T`, `sshd_config` and its `Include` files | `sshd` | built |
| `sshd_host_keys` | `sshd -T`, then as `file_meta` for each path | `sshd` | built |
| `sysctl`, `sysctl_persisted` | `/proc/sys`, and `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d`, `/usr/lib/sysctl.d`, `/lib/sysctl.d` | `sysctl_d` | built |
| `config_value`, `limits` | The files of `config_files`, and `dpkg-query` for the version of `aide` | `config`, `limits`, and `dpkg_status` for the version | built |
| `pam_stack` | `/etc/pam.d`, `/usr/lib/pam.d` | `pam` | built |
| `account_state` | `getent passwd` for whether the account exists, and the line of the account in `/etc/shadow` | `passwd_shadow` | built |
| `sudo_defaults`, `sudo_rules` | `/etc/sudoers` and the files that it includes, through `cvtsudoers -c '' -f sudoers` [Assumption A8] | `sudoers` | built |
| `package_versions`, `apt_sources`, `apt_sources_unsigned` | `/var/lib/dpkg/status`, `/var/lib/dpkg/updates`, `/etc/apt/sources.list`, `/etc/apt/sources.list.d` | `dpkg_status`, `apt_sources` | built |
| `accounts`, `groups` | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/login.defs` | `passwd_shadow`, and `shell_settings` for `UID_MIN` | built |
| `shells`, `root_path`, `shell_settings` | `/etc/shells`, `/etc/login.defs`, `/etc/environment`, the login shell's files, and `/etc/passwd` and `/etc/group` for the names of `root_path` | `shell_settings`, `login_shell` for `shell_settings`, and `passwd_shadow` for the names | built |
| `file_meta`, `glob_meta` | `lstat`, `getent passwd <uid>`, `getent group <gid>` | none | built |
| `mount`, `mount_persisted` | `findmnt`, `systemctl show` and `systemctl cat` of the mount unit, and `/etc/fstab` for `/dev/shm` and for a line that systemd has not read | `findmnt`, `systemd_show`, `systemd_cat` (unit files with their drop-ins, the last `Options=` wins) and `fstab` | built |
| `unit`, `active_units` | `systemctl show` | `systemd_show` | built |
| `listening_ports` | `ss -Hlntu --cgroup`, or `ss -Hlntu` when `ss` has no `--cgroup`, `nft list ruleset` and `nft -j list ruleset` | `ss`, `cgroup`, `nft_input`, `nft_clear` | built |
| `firewall_input`, `seawall_tables` | `nft list ruleset`, `nft -j list ruleset`, `/etc/seawall-target/nftables/` | `nft_input`, `nft_clear` | built |
| `kmod` | `/proc/modules`, `modprobe -n -v --show-depends`, and whether `/lib/modules/<release>/modules.dep.bin` exists | `modprobe_d` | built |
| `audit_status`, `audit_ruleset`, `audit_ruleset_persisted` | `auditctl -s`, `auditctl -l`, `/etc/audit/rules.d` | `audit_rules` | built |
| `time_sync` | `timedatectl show` | `timedatectl` | built |
| `kernel_release` | `uname` | none | built |
| `apparmor` | `/sys/module/apparmor/parameters/enabled`, `aa-status` | `apparmor` | built |
| `kernel_cmdline` | `/proc/cmdline` | `cmdline` | built |
| `grub_password` | `/boot/grub/grub.cfg`. In the Red Hat family, `/boot/grub2/grub.cfg`, and `/boot/grub2/user.cfg` when the first file uses its password | `grub` | built |
| `banner` | `/etc/issue`, `/etc/issue.net`, `/etc/motd` | `banner` | built |
| `apt_setting` | `apt-config dump <key>` | `apt_config` | built |
| `scan` | The walk, `/proc/self/mountinfo`, `/proc/1/mountinfo`, `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/var/lib/dpkg/info/*.list` and `*.md5sums`, `/var/lib/dpkg/diversions`, `dpkg --verify`, `getent`, `ionice` | `mountinfo`, `dpkg_info`, `nsswitch`, `passwd_shadow` | built |

**The RPM database.** The module `rpmdb` reads the packages of releases 9 and 10 of the Red Hat family, and no fact uses it yet.
The database is a SQLite file with a write-ahead log, and the reader takes both as bytes, with no SQLite library and no program.
The files are `rpmdb.sqlite` and `rpmdb.sqlite-wal`, in `/var/lib/rpm` on release 9 and in `/usr/lib/sysimage/rpm` on release 10.
The helper takes no lock, so rpm can write during the read.
It reads both files whole, then again piece by piece against the first copy, and compares the device, the inode, the size and the times of each file from before and after.
When something differs, it waits 200 ms and tries again, 3 times in all, and then the read fails.
A missing main file counts as a failed try too, because a rebuild of the database moves the old folder away before the new one takes its place.
The bytes alone are not enough, because rpm empties the log, and a page can change and change back between two reads.
A write in the same clock tick as the last write before the read can still stay unseen.
A mix of two lists then needs the whole first read and several transactions inside that tick.
The reader refuses every form that it does not know, and a database with no package.
Its limits are 256 MiB for the main file, 64 MiB for the log, 8 MiB for a row and 10,000 packages, and it reads each page once.
During a large update of release 9, the log can be longer than its limit, so the packages cannot be read until the update ends.
The main file keeps its free pages.
On release 10, a server with 1,347 packages, all installed again in one update, had a file of 148 MiB, which is below the limit.
With both files near their limits, the read took 328 MiB of memory at its peak.
The units of the reads set no limit for the memory.
A log with an incomplete last frame or an invalid header is an error.
SQLite reads on without that part, but a commit can be lost there.

The base design's 7 facts keep their logic, in the modules `os_release`, `sshd`, `passwd_shadow`, `dpkg_status`, `ss` and `nft`.

**Kernel and boot values.**

*   **`sysctl_persisted`** replays the list of assignments that `systemd-sysctl` makes.
    Of two files with one name, the one in the first folder counts, and a link to `/dev/null` or to nothing hides the later ones.
    The files are read by name, and a later line wins over an earlier one.
    An exact key wins over a glob in either file order, and of two globs the later one wins.
    A glob that comes again with the same value keeps its first place.
    `-key` without a value takes the key out of the globs.
    `systemd-sysctl` does not read `/etc/sysctl.conf`: Debian 12, Ubuntu 24.04 and older releases link to it from `/etc/sysctl.d`, and Debian 13 does not.
    The fact does not read the credential `sysctl.extra`, and it does not ask whether a key that a glob matches exists.
    A glob with a brace, a backslash or a character class such as `[[:alpha:]]` cannot be read when no line names the key itself.
*   **`kmod`** reads what `modprobe -n -v --show-depends` prints.
    Without `--show-depends`, a loaded module and a built-in one both print nothing.
    `loadable` is a module with an `insmod` line of its own, and `absent` one that is built in or that the folder of the running kernel does not have.
    `disabled` is a module whose `install` command is `/bin/false`, `/bin/true` or one of these two in `/usr/bin`, with nothing after it but plain words, because `modprobe` prints the options of the module there.
    Any other command gives `loadable`, because a shell runs it and it can load the module.
    Of several `install` lines, the last one decides, because the lines of the modules that a module needs come before its own.
    A `blacklist` line alone leaves a module `loadable`, because `modprobe <name>` still loads it.
    A line `alias <module> off` leaves it `loadable` too: `modprobe` then prints nothing for this name and exits 0, but the kernel can ask for the module by another alias, such as `fs-cramfs` for `cramfs`, which still loads it.
    A module that needs a disabled module is `loadable`, although `modprobe` stops at the disabled one: the output does not tell a needed module from one of a `softdep` line, whose failure `modprobe` ignores.
    When the folder of the running kernel is missing, `modprobe` finds no module at all, so the fact cannot be read.
*   **`apparmor`** is `disabled` when `/sys/module/apparmor/parameters/enabled` is missing or not `Y`.
    Else the counts come from the text of `aa-status`, where each count line must stand once.
    The JSON of AppArmor 3.0.8 is not valid when no profile is in enforce mode.
    Exit 2 of `aa-status` means that no profile is loaded and gives `enabled 0 0 0`.
*   **`grub_password`** is `set` with a `password` or `password_pbkdf2` line and a `superusers` list that is not empty, because GRUB asks for no password without a superuser.
    It reads the lines of `grub.cfg` and not the script: it follows no `source` line, and a line in a block that GRUB does not run counts.
    In the Red Hat family, each `grub.cfg` has the block `if [ -n "${GRUB2_PASSWORD}" ]`, also on a server with no password.
    `grub2-setpassword` writes that variable to `user.cfg`, so the lines of the block count only when this file sets it.
    A missing `user.cfg` sets no password, and one that cannot be read ends the fact.
*   **`banner`** is `os-info` with `Debian` or `Ubuntu` before a version number, in upper or lower case, also with `GNU/Linux` between them.
    In `issue`, one of the escapes `\S`, `\s`, `\r`, `\m` and `\v` is `os-info` too, because `agetty` prints the system, its version or its machine type in their place.
    Nothing replaces them in `issue_net` and `motd`, so a backslash there is plain text.
    The name alone does not count, because the stock `/etc/motd` of Debian has it.
*   **`apt_setting`** asks for the one key, so no other setting of APT is read.
    `yes`, `true`, `with`, `on`, `enable` and `1` print as `true`, and `no`, `false`, `without`, `off`, `disable` and `0` as `false`, in any case.
    Any other text of such a key cannot be read, because APT takes some spellings, such as `01`, as a yes.
    `APT::Periodic::Enable` is a number, because `apt.systemd.daily` compares it with 0 in the shell and turns every periodic run off for 0.
    It prints without leading zeros.
    A value of ASCII letters only prints as it is: the comparison fails for a word, also for `false`, and the periodic runs stay on.
    Any other value, such as `+0`, cannot be read, because the shell takes some of them as 0.
    An empty value is `unset`, as for APT.
*   **`apt_sources_unsigned`** reads the files of `apt_sources` with the same parser, and prints the same four fields after the name of the option.
    A source with both options gives two lines, and a disabled one gives none.
    An option name counts in lower case in a `.list` file and in any case in a `.sources` file, and the last of a repeated option counts, as for apt.
    The words for yes and no are those of `apt_setting`, and any other value makes this fact unreadable, but not `apt_sources`.
    apt ignores `Allow-Insecure` in a `.sources` file, although its manual names the field.
    The fact prints it all the same, because a later apt can obey it.

**The account and login facts.** The lines of `accounts`, `groups`, `shells`, `root_path` and `shell_settings` have a fixed number of fields, 15, 3, 1, 5 and 3, separated by one space, and no empty field, because the comparisons split a line on single spaces.
In a name, a path or a shell, any byte outside `!` to `~`, and the backslash, prints as a backslash and three octal digits.
A line of `/etc/passwd`, `/etc/shadow` or `/etc/group` of an unexpected form makes the fact exit 1, so no line is left out in silence.
[helper/install.md](../../helper/install.md) says how each file is read and what the facts do not see.

The raw outputs of these sources on freshly provisioned clean machines of Debian 13 and Ubuntu 24.04 are in `crates/checks/tests/fixtures/range/`, and each parser copies its fixtures from them.
The firewall fixtures of `nft_input` were recorded in containers, because the clean machines have no firewall.
The fixtures of `ss -Hlntu --cgroup` were recorded in containers too, as the account of the check service in its unit.
The fixtures of `findmnt` were recorded in containers too, because the clean machines have no hidden mount.

### Mount options

`mount` reads `findmnt -rn -o ID,PARENT,TARGET,FSTYPE,OPTIONS`.
An empty listing exits 1 and never gives `not-separate`.
A mount on a folder above can hide a mount, and `findmnt` still lists the hidden one.
The order of the lines does not show which one is hidden, because `mount --move` keeps the place of a mount in the list.
So the parser starts at the mount of `/` and follows the parents down to the folder, as the kernel does.
A hidden mount gives `not-separate`.
A mount that someone puts on `/` after the boot does not count, because the running processes keep their root below it.
A repeated id, a parent that is not in the listing, a loop, or two mounts on one folder with the same parent exit 1.

`mount_persisted` reads the mount unit, because systemd mounts from it at boot.
The generator of systemd makes a unit from each line of `/etc/fstab`, and a unit file in `/etc/systemd/system` comes before that one.
So the unit has the precedence decided already.
`findmnt --fstab` does not: it lists both of two lines for one target, where systemd takes the first, and on Debian 13 it crashes on a line that it cannot parse.
`systemctl show -p Options` is no source either, because it prints the running options.

For every id but `dev_shm`, the helper runs `systemctl show` and then decides in this order:

1.  A source that comes before the file of the loaded unit exits 1, because the next boot takes the mount from there.
    systemd reads a unit file in `/etc/systemd/system` first, then the line of `/etc/fstab`, then a unit file in `/usr/local/lib/systemd/system`.
    `NeedDaemonReload` stays `no` for a source that is new, so the helper looks for these itself and compares them with `FragmentPath`.
    This also holds for a unit that systemd does not find yet.
2.  `NeedDaemonReload=yes` exits 1, because the files of the loaded unit changed.
3.  A unit that is masked until the boot only (`masked-runtime`) exits 1.
    A unit that is not found or masked gives `none`.
4.  A mount with no unit file, such as one made by hand, gives `none`.
5.  `enabled-runtime` gives `none`.
6.  `static`, `enabled`, `disabled` and `generated` give `none` when no other unit wants or requires the mount, as for a `noauto` line.
    A disabled unit can still mount at boot, because `basic.target` requires `/var/tmp`.
    So a disabled unit needs `basic.target`, `local-fs.target` or `sysinit.target` there, and exits 1 when only other units ask for the mount.
    Otherwise the value is the last `Options=` of the `[Mount]` sections in `systemctl cat`, or `defaults` when it is empty.
    A unit file or drop-in below `/run` that no generator of systemd wrote exits 1, because it is gone after the boot.
7.  Any other state exits 1.

systemd mounts `/dev/shm` itself with `nosuid,nodev` and makes no unit for it.
`systemd-remount-fs` then applies the line of `/etc/fstab`, and a flag that the line lacks is lost.
So `mount_persisted dev_shm` gives the options of the line, or `nosuid,nodev` when there is none, and never `none`.
Two lines, or a line without options, exit 1.

An option prints only when it is a known flag with no value.
Any other option prints as `<blanked>`, because an option can hold a password, as `password=` of cifs does.
A flag that a later opposite one cancels, as in `nodev,dev`, does not print.
A file system type of an unusual form prints as `<blanked>` too.

These facts have limits:

*   On Debian 12, Ubuntu 22.04 and Ubuntu 24.04, systemd does not report a drop-in that was added without `systemctl daemon-reload`, so `mount_persisted` misses it.
*   `user` and `users` imply `nosuid`, `nodev` and `noexec`, and `owner` and `group` imply `nosuid` and `nodev`.
    `mount_persisted` prints only the options that are written, so a check for an implied one gives a false finding.
*   A line with `x-systemd.automount` gives `none` for `mount_persisted`, and `mount` shows the type `autofs` until the first use.
    Both are false findings.
*   A ZFS dataset that ZFS mounts itself, such as through `zfs-mount.service`, has no unit file and no line of `/etc/fstab`.
    `mount_persisted` then gives `none`, although the dataset comes back with its options at each boot, so a check of an option gives a false finding.
    The advice of these checks names `zfs set`, because a line of `/etc/fstab` for such a dataset fails at the boot.
*   `mount` gives `not-separate` for a folder that does not exist, such as `/var/log/audit` without auditd.
*   Another unit can want the mount and still not start at boot, or want it through a link in `/run`.
    `mount_persisted` then gives options although the boot does not mount, except for a disabled mount unit.
*   In a system container, the container manager mounts `/dev/shm`, and `mount_persisted dev_shm` does not see its options.
*   In a container with a read-only `/sys`, systemd makes no mount unit for a line of `/etc/fstab` whose source is a device.
    `mount_persisted` then exits 1 with the reason for a reload, also after `systemctl daemon-reload`.

### Audit rules

`AUDIT_RULES` in `crates/protocol/src/tables.rs` holds the rules of each entry of `audit_rulesets`.
They follow the STIG rules that the catalogue names.
`missing <n>` counts the table rules that are not covered.
Where the helper cannot be sure, a rule counts as missing, so a finding can be false.

The reader accepts only the lines of this list.
They are the forms of the example rules that the `auditd` packages of the supported systems ship, and of the usual hardening guides.
Every other line exits 1 with a reason, because it can take a rule away or end the load, and the fact is then not known.

*   An empty line, and a comment with `#` as its first character.
*   A setting alone in its line: `-D`, `-i`, `-c`, `--loginuid-immutable`, `-f` with `0`, `1` or `2`, `-e` with `1` or `2`, `-b` with a number, and `--backlog_wait_time` with a number up to 60000.
*   A watch: `-w <path>`, then `-p <accesses>`, then `-k <key>`.
    The last two can be left out.
*   A rule: `-a always,exit` or `-a never,exit`, then `-F arch=b64` or `-F arch=b32`, then the options, then the key as `-k <key>` or `-F key=<key>`.
    The two words after `-a` can change places, and `arch` and the key can be left out.
    A key needs a system call or a path in the same rule.
    The options are, in any order:
    *   `-S` with names of system calls that the reader knows, which need `arch`, or with `all`.
    *   `-F path=` or `-F dir=`, one of them and once, and with it `-F perm=`.
        In a rule file, `perm` never stands with the name of a system call, because `auditctl` 4 adds the calls that `perm` stands for to the rule.
    *   `-F auid>=<number>`, `-F auid=<number>`, and `-F auid=` or `-F auid!=` with `unset`, `-1` or `4294967295`.
    *   `-F uid=` and `-F euid=` with a number or `root`.
    *   `-F a0` to `-F a3` with `=` or `&` and a number.
    *   `-F exit=` with `-EACCES`, `-EPERM`, `-EINVAL` or `-EIO`, and `-F success=` with `0` or `1`.
    *   `-F exe=<path>` and `-F subj_type=<name>`.
    *   `-C uid!=euid`, `-C euid!=uid` and `-C auid!=obj_uid`.
*   `-a never,task` or `-a task,never`, with nothing more.
*   `-a never,filesystem -F fstype=` with `tracefs` or `debugfs`.
*   `-a never,user -F subj_type=<name>`.
*   `-a always,exclude -F msgtype=` with `CRED_REFR` or `CRYPTO_KEY_USER`.

In all of them, only spaces separate the words, and none stands at the start or the end of a line.
A field is there once with each operator.
A path is absolute, has at most 255 bytes, and holds only letters, digits and `._-+@:/`, with no empty part, `.` or `..`.
A key has at most 128 letters, digits, `.`, `_` and `-`, and starts with a letter, a digit or `_`.

These lines are also refused:

*   A line above 6,142 bytes, because `auditctl` takes the rest of it for a new line.
*   A line with a quote, a backslash or a control character, also the carriage return of a Windows line end.
    A comment can have quotes, backslashes and tabs.
*   A system call that the architecture of the server does not have, because `auditctl` ends the load there.
    On `aarch64` this holds in a rule file also for a rule with a path, for all calls of `b64` or with `-S all`, and with a `perm` other than `x`.
*   `dir` for a path that the table knows as a file, and `path` for one that it knows as a folder.
*   In the rule files, a rule that is there twice, because `auditctl` ends the load at the second one.
*   In the output of `auditctl -l`, a rule with `-a` that has a path, with `perm`, a key or both, and nothing more.
    With `perm`, `auditctl` prints a real rule of this form as a watch, so this one has a space in its path.
    With a key only, the output does not tell the two apart.
*   In the output of `auditctl -l`, two spaces in a row, because the first one is the end of a path.

The two facts then compare the rules in the same way:

*   Keys count for nothing.
    Other spellings of one value are equal, such as `auid!=unset` and `auid!=-1`.
    `/bin` and `/sbin` stand for `/usr/bin` and `/usr/sbin`.
*   A rule of system calls is covered when each call, for `b64` and `b32` apart, is in an `always,exit` rule with no field or comparison that the table rule lacks.
    So several rules can cover one, and a wider rule counts.
    A rule with no `arch` counts for `b64` only.
*   A watch is covered by a watch of the same path with the same accesses or more, or by an `always,exit` rule with `path` or `dir` and no `arch`.
*   Fields are compared as text, so `auid>=500` does not cover `auid>=1000`.
*   A rule that can hide an event makes each table rule that it can hide count as missing, wherever it stands and also when another field makes it narrower.
    These are `never,exit` rules for the same calls, and `never,task`.
*   On `aarch64`, the table leaves out the system calls that the kernel does not have there, such as `open` and `chmod`.

`audit_ruleset_persisted` reads the files and never runs `augenrules`.
It exits 1 when the name of a `*.rules` file has other characters than letters, digits, `.`, `_` and `-`, or does not start with a letter or a digit.
The shell of `augenrules` skips some of these names, and takes others, such as `[a].rules`, for other files.
It also exits 1 when any name in the folder has a line feed, because `augenrules` reads that name as two.
`augenrules` joins the files with nothing between them.
When a file does not end in a line feed, its last line and the first line of the next file become one line, and the boot loses a rule.
So the fact exits 1 when there is more than one file and one of them, not empty, does not end in a line feed.
This also holds for the last file, where nothing is lost, because the helper does not work out the order of `augenrules`.
A missing folder has no rules, and a file that cannot be read exits 1.

These facts have limits:

*   `auditctl -l` prints a `never` rule on a path, with no system call and no other field, as a watch.
    So `audit_ruleset` can be `complete` while such a rule hides the events of that path.
    `audit_ruleset_persisted` sees the rule when it is in a rule file.
*   `auditctl -l` prints a space in a path as it is, so the end of a path can look like a field.
    In a rule with more fields than `perm` and a key, such as `auid`, `audit_ruleset` then takes the path for a shorter one and can be `complete`.
    `audit_ruleset_persisted` refuses such a rule, because it needs a backslash.
*   `auditctl -l` prints a line feed in a path or a key as it is, so the rest of it can look like rules of its own.
    `audit_ruleset` then counts those rules and can be `complete`.
    Only root can load such a rule, and only by hand, because a rule file cannot hold it.
*   `auditctl -l` prints a rule that has only a path, `perm` and a key as a watch, and does not tell `path` from `dir` there.
    It also does not tell for which machine `arch` stands.
    `audit_ruleset` reads both as the usual form.
*   `auditctl` stops at a rule that this server refuses, such as a path whose parent folder is missing.
    `audit_ruleset_persisted` does not see that, and `audit_ruleset` does after the next load.
*   Without the folder `/etc/audit/rules.d`, `augenrules --load` loads the `/etc/audit/audit.rules` that is there.
    `audit_ruleset_persisted` does not read that file, so it counts its rules as missing, a false finding.
*   A watch in the form with `arch=`, `path=` or `dir=` and `perm=` counts as missing, a false finding.
    The sample rules of `auditd` on Debian 13 use this form.
*   A usual rule can be outside the list, and the fact is then not known.
    One is a rule with the name of a user other than `root`, such as `uid=chrony`, because `auditctl` ends the load when the server does not have that user.
    Another is a rule with the system call `fchmodat2`.
    Of the four systems, only `auditctl` of Debian 13 knows this call, and the others end the load there.
    A rule that is there twice is also refused after `-i` or `-c`, which let `auditctl` go on.
    They count only for the lines after them, and the helper does not work out the order of the files.
    One more is a rule with `perm` before `path` or `dir`, which `auditctl -l` prints with the path joined to the accesses.
    An example rule file for package installers, `44-installers.rules`, has this form on Debian 12, Ubuntu 22.04 and Ubuntu 24.04.

### Firewall values

The facts `listening_ports`, `firewall_input` and `seawall_tables` read the text form of `nft list ruleset`, as `listening` does.
The JSON form alone has too little.
In rules of ufw and iptables, it does not show the connection states, the ports of a multi-port match or a log prefix, and nftables 1.0.2 shows only that a match is there.
Before nftables 1.1.3, the flags of a table are wrong in it, and a `dormant` table can cut the output off, with exit 0.
So the JSON form is only the proof that the text is clear ("The text is clear" below).
The helper reads the tables of the families `ip`, `ip6` and `inet`, leaves out tables with `flags dormant`, and follows each input base chain through its jumps and gotos.
Only a chain of the type `filter` counts as an input base chain.
The kernel passes a new connection through an input chain of the type `nat` only while something makes it track connections, such as a `ct` match in another chain.
So the policy and the rules of a `nat` chain close no port, open none and guard nothing here, and such a chain shows no manager.
The matches of a jump count for every rule that it leads to.
One reader serves these facts and `listening`, and it reads what a rule lets in like this:

*   **Sets.** A set, literal or named, holds the addresses of all its elements together, and the element `*` holds every address.
    A source match that holds every address of the family limits nothing.
*   **Concatenations.** An element of `ip saddr . tcp dport` holds its source address, unless another of its values rules the packet out: a protocol that is neither TCP nor UDP, the interface `lo`, a `ct state` with neither `new` nor `untracked` or, for `listening`, another port or protocol than the one it asks about.
    An element that the helper cannot read holds every address.
*   **Verdict maps.** Each element goes to its own verdict: `accept`, `jump` and `goto` let its addresses in or on to the chain, and `drop` and `return` let none in.
    `continue` hands its addresses to the rest of the rule, and a packet that matches no element leaves the rule at the map.
    A match after the map does not limit the elements of the map.
*   **Masks.** For `listening`, a source under a mask, such as `ip saddr & 0.0.0.1`, counts as many addresses as its values stand for.
    `firewall_input` takes such a match as unknown.
*   **IPv6 next header.** `ip6 nexthdr` looks only at the first header after the IPv6 header, and TCP or UDP can stand behind an extension header.
    So it rules them out only when it is not negated and none of its values is an extension header that the kernel steps over: hop-by-hop options, routing, fragment or destination options.
*   **Missing options and chunks.** A packet of any protocol has no TCP option and no SCTP chunk, so a match that a missing one can meet implies no protocol.
    Examples are `sctp chunk data missing`, `tcp option maxseg != exists` and `sctp chunk data vmap { missing : accept }`.
    The protocol follows only from `exists`, from `!= missing`, from a field of the option or the chunk, such as `sctp chunk data flags`, and from a raw option, such as `tcp option @34,8,8`.
    The helper looks at the form of the match and not at its elements, so any set or map of a chunk implies no protocol.
*   **Statements.** The value after `set` or `to` is no match, except the keys of a map that looks it up.
*   **Conntrack.** The source of `ct original` limits an accept, and the source of `ct reply` does not, because it is the server.

What the helper cannot know limits nothing, so the answer is then on the open side:

*   A match that the helper does not know, also one that no packet meets, such as `ct mark vmap { 0x1 : accept }`.
*   An element for a destination address, a mark or another value that the packet does not have.
*   A `drop` that stands before an accept.
*   An input chain of the type `nat` with `policy drop` or a drop rule, also when something tracks connections and the chain does drop.
*   A source under a mask that shares addresses with another accept, for `listening`: the shared addresses count twice.
    So `ip saddr & 0.0.0.1 == 0.0.0.1 accept` with `ip saddr 0.0.0.0/1 accept` gives `allowed`, although a quarter of the addresses cannot get in.
*   A negated source, and a negated concatenation such as `ip saddr . tcp dport != { 10.1.1.1 . 22 }`.
*   A concatenation with no source, such as `iifname . tcp dport`: it limits the address family and the protocol, and not the port, the interface or the state.
*   A field under a mask other than the source, such as `tcp dport & 0xfff0`, and the operators `|`, `<<` and `>>` on a source.
*   The values after a `0` in an element, because `nft` can print them wrong.

When the helper is unsure, each field has the value that gives a finding: policy `accept`, `loopback_guard`, `ssh_limit` and `ruled` `no`, unit `-`, and table `missing`.
A ruleset or `ss` output of another structure exits 1.

A server can send any text, also one made to keep the helper busy.
So each read of a ruleset, also that of `listening`, has one limit on its work.
Every byte of the text counts, every token of a rule, every item that the helper keeps, such as a rule, a match or a range, and every step of a walk or a join, with a jump counted by the number of chains that the walk is in.
The limit covers the memory too, because a kept item costs more than a step.
A ruleset of 20,000 rules that each block one address needs less than half of the limit, and a text above 8 MB is over it.
At the limit the helper drops what it has found and gives a fixed answer: `mixed accept no no` for `firewall_input`, `no` in the field `ruled`, `missing` for each table, and `allowed` for `listening`.
The manager is `mixed` there, because that word gives a finding in each check that reads the manager.
A structure that the helper refuses before it reaches the limit still exits 1.
The amount of work comes from the text alone, in the order of the text, so one text always gives one answer.

Another program can change the rules while `nft` lists them.
`nft` 1.0.2 of Ubuntu 22.04 then sometimes exits 1 with no text, and `nft` 1.1.3 of Debian 13 sometimes exits 0 with a listing that has a table twice and lacks rules.
So the helper drops a listing that failed or that has the same table twice, and lists the rules again, at most 10 times with 200 ms between two tries.
The new tries of one helper call, a batch included, share 5 seconds, and a new try starts only when one as long as the last fits into what is left.
The new tries run in the check service, which asks the firewall reader again for each one.
So the new tries do not use up the channel timeout of a call or a batch.
After the last try of the text, the four facts exit 1.
The reason has the number of tries and what the last one gave: the exit code with the first line of `nft`'s standard error, `ended by a signal` or `a table is listed twice`.
It also names a change of the rules as a possible cause, unless `nft` gave an error text.
When `nft` cannot start, there is no second try of a listing.

`apply`, `confirm` and `reverse` of `firewall_restrict_port` list the tables with `nft list tables`, and `apply` also looks for its table with `nft list table inet <table>`.
A change of the rules can end these listings in the same way, so they get the same new tries.
An error text of `nft` ends the tries of `nft list table inet <table>` at once, because a table that is not there gives such a text.
`nft list tables` names no table, so an error text is no answer, and the helper tries it again within the same time.
So a real error of `nft list tables` shows up to about 5 seconds later, and the reason has the error text of the last try.
A `nft list tables` that names a table twice counts as failed, also in the last try, so a wrong listing never shows that a table is gone.
The listings of one call and its read of `listening` share the 5 seconds.
`apply` keeps 2 of them for its restore, so its other listings and the read of `listening` have 3.
So the read of `listening` can get fewer tries than a read by itself, and `apply` can then take back a step that worked, which is the safe direction.
A change of the rules can also make `nft delete table` fail.
So `reverse` and the restore of `apply` run the delete and then `nft list tables` again until the table is gone, with the same number of tries, the same pause and the same 5 seconds.
The exit code of the delete does not count, so a table that is already gone needs no new try.
Each round has one listing, and a listing that fails starts the next round, also when `nft` cannot start.
When the table stays, the reason says that Seawall's rules are still loaded and gives the `reverse` command that removes them.
When the last listing failed, the reason says that they can still be loaded, with the same command.
The 5 seconds are below the shortest guard delay, 30 seconds, and below the shortest wait for the lock of the table files, the 10 seconds of `load-ruleset`.
A build of the helper fails when the constants do not keep this.
The 5 seconds limit when a new try starts, and not how long it runs, because no run of `nft` has a time limit.
They also leave out the first try of each listing and the other work under the lock, so a slow run can still hold the lock longer than `load-ruleset` waits.
After the last try, the mode fails with the exit code of a listing that failed once.
The listing after a load in `load-tables` has no such tries, because that mode has its own ("The firewall boot unit").

**The text is clear.** `nft` prints a name, a comment and a log prefix without an escape, so a quote, a comma, a blank, a brace or a line end in one of them can look like another rule.
`nft -j list ruleset` escapes them.
So the helper runs it after the text, and a value that claims something counts only when both agree that the text has one reading.
`is_clear` in `crates/protocol/src/parse/nft_clear.rs` decides this for the four facts, from a closed list:

*   **Names.** A name of a table, a chain, a set or another object has only letters, digits and `_`, `.`, `/`, `-`, `:` and `@`, and starts with a letter, a digit or `_`.
*   **Texts.** A comment and a log prefix hold no quote and no control character.
    A comma, a blank or a brace is fine there, because the reader leaves quoted text out.
    Any other string, such as the name of an interface, has no quote, comma or brace, and no word that starts a statement.
*   **Structure.** Text and JSON have the same chains with the same hook, policy and number of rules, and the same sets and maps, each once.
*   **Lines.** Before nftables 1.0.9, the JSON leaves out the comments of tables, chains and some objects, and such a comment can hold a line end.
    A name or a text of iptables can too, and is never in the JSON.
    Such a text can print a rule that is not there, and hide a real one in a block that it opens.
    So a table holds only the first lines of blocks and `flags` and `comment` lines that open no brace, text and JSON have the same number of blocks, each line has an even number of quotes, and no comment or empty line stands behind a rule.
    Only a chain with no name (`jump { ... }`) makes a rule longer than one line.
    From its `jump {` on, such a rule is word for word the chain of the JSON, and the last brace of the chain is the one that ends it.
    No line of such a rule starts with a `#`, because the reader skips that line and the JSON has it.
    The flags of a table are one line before its comment.
    A rule with only a comment, which nftables cannot load from text, makes the text unclear.
*   **Chains with no name.** A ruleset with a chain with no name (`jump { ... }` or `goto { ... }`) and a free text is unclear, wherever the two stand.
    A free text is a comment, a log prefix, or a match or target of iptables.
    It can print a rule that takes in the lines of such a chain, and the forms of that have no end.
    The check looks for both in the whole text and in the JSON, before the reader joins or skips a line.
    The cost: a ruleset that a person wrote with both gets the unsure answer.
    ufw, firewalld, Docker and iptables write no chain with no name, and without a free text such a chain keeps its exact answer.
*   **Rules of iptables.** Their texts are not in the JSON.
    iptables writes one counter in each rule and at most one target behind it, so any other form is unclear: `nft` prints an empty line for a rule that has only a comment, and a name with a line end can stand in for that line.
    A rule that only matches, counts or logs closes and opens nothing, so its texts do not matter.
    The JSON decides that a rule is such a one, and its text then has no word of a verdict outside quotes.
    In any other rule, a quoted string can stand only at a known place: an interface, a time, the name of an extension, the numbers of `u32`, a log prefix, the name of a conntrack helper or the text of a `string` match.
    A log prefix is the last string of its rule.
    A quote in the name of a helper or in the text of a `string` match can make it look like two strings with a match between them.
    So between such a string and the next one stand only words that close nothing: the start of a match that the reader does not know, or the counter and the start of a target.
    A quote in each of two texts can also hide what is between them, in a string that runs from one into the other.
    Such a string ends with the words that `nft` prints before the quote of a text, or it holds the `#` or the `meter` before a name that nftables 1.0.2 prints without quotes, or the counter before a target.
    A string of this form makes the text unclear, unless it is the first text of its rule and no such name stands before it.
    nftables 1.0.2 prints the name of a hashlimit without quotes, and it has to be one ordinary name before the braces with its rate.
    It prints the names of an ipset and of a `recent` list behind a `#`, without quotes too.
    A second `#` can be a part of such a name, and the matches behind it too.
    `nft` prints `src`, `dst` or `side:` behind each such name, so with a second `#`, none of these words stands behind the matches that follow the last comment.
    Text and JSON have the same number of counters in the rule, because such a name can print one.
    All versions print the names of an interface group, a `realm` and a connection label without quotes, and a label can hold blanks.
    So a rule with a connection label is unclear, and a group or a `realm` has to be a number, or the name that the system itself gives to the number 0.
    The interface name of a `TEE` target has no quotes either, so no word of a verdict stands behind the first word of a target.
    A jump and `tproxy` are exceptions, because the name of the chain is in the JSON and `nft` itself prints an `accept` for `tproxy`.
*   **The rest.** JSON that is cut off, an object of a kind that is not in the list and a byte that is no UTF-8, which `nft` leaves out of the JSON without an error, make the text unclear.

When the text is not clear, another program can have changed the rules between the two listings, so the helper waits 200 ms and lists both again.
The JSON has the handle of each table, chain and rule, and the kernel gives each new one a new handle.
Two JSON listings in a row with the same handles prove that the ruleset stood still while the text between them was read.
Only then is the answer the fixed answer of the work limit.
When the handles change in each of 10 tries, the fact exits 1, as it does for a text that never settles.
The first two tries are free, because an unclear ruleset needs both, and the later ones and each pause are a part of the 5 seconds.
A listing of the JSON gets the same new tries as one of the text, also when it has the same table twice.
Only its first new try comes after 5 ms instead of 200 ms: it follows the text at once, so another program that changes the rules all the time interrupts it more often.
After its last try, the fact exits 1: a JSON that nobody read says nothing about the text.
So does a JSON over the 64 MiB that the firewall reader gives at most, and one that uses up the time of a batch.
The JSON needs no other limit: a text over the work limit needs no JSON, and the check goes over the bytes once and keeps only the names of chains and sets.
For 20,000 short rules it is about 8 times as long as the text.
A value that claims nothing, such as `allowed`, needs no JSON and is read twice too: while a transaction replaces the ruleset, `nft` can show a new chain without its drop policy for a moment.
A table with `flags dormant` can so make each answer unsure before nftables 1.1.3.
The check was compared with the dumps of the test suite of nftables 1.1.6 and with rulesets of ufw, firewalld, Docker, fail2ban and iptables on nftables 1.0.2, 1.0.6, 1.0.9, 1.1.3 and 1.1.6.
Of those, only the ones with a dormant table and cut-off JSON, and those that a person wrote with a chain with no name beside a comment or a log prefix, lose their answer.
Ordered pairs of 26 ordinary matches of iptables and ordered triples of ten were loaded too, with `ACCEPT`, `DROP` and `LOG`, on the same five versions.
Of these 19,350 rulesets, 520 lose their answer, in two forms:

*   328 on nftables 1.0.2, whose JSON does not say that a target is `LOG`: a rule that logs with a prefix, with `-m helper` or `-m string` before another match that prints more than a quoted string, such as `ct helper "ftp" ct state new counter packets 0 bytes 0 log prefix "hi"`.
*   192 on all versions, a rule with three matches: `-m helper`, or `-m string` on nftables 1.0.2, then a match that prints more than a quoted string, then one with a quoted string, such as `ct helper "ftp" ct state new xt match "recent" counter packets 0 bytes 0 accept`.

Such a rule keeps its answer with `-m helper` or `-m string` as its last match.
A log prefix or a text of `string` with a `#`, `meter` or `counter packets` between blanks, such as `fw # drop`, also loses its answer behind another such text or behind a name without quotes.
A rule with `-m connlabel`, or with `-m devgroup` or `-m realm` and a group or `realm` that has a name, loses its answer on all versions, except when it only logs on nftables 1.0.6 and later.
`nft` prints the name of a group or a `realm` also when the rule was written with its number, but not when it has a mask, such as `--src-group 5/0x7fffffff`.

The text differs between nftables versions.
nftables 1.0.2 of Ubuntu 22.04 prints a match that it does not know as a comment, such as `# recent: SET name: ...`, and newer versions print `xt match recent`.
The helper reads both forms of `recent`, and it keeps a rule whose line starts with such a comment.
Any other comment is an unknown match, and none of its words is read as a part of the rule: the name of a set or of a `recent` list can be `accept` or `reject`.
The matches after a comment count when its end is clear, as for `recent`, `match-set` and `#conn`.
Otherwise they are left out up to the counter, which leaves the accept or jump of the rule with fewer matches, so an open port is not hidden.
When a match on a connection state without `new`, on a destination port or on an incoming interface is left out, the accept names no port, because it can let in no new packet to that port.
Every incoming interface counts here, not only `lo`.
A quote inside the name of a set or of a `recent` list makes the text unclear.

A rule of iptables with the target `NFQUEUE` prints as `queue`, or as `xt target "NFQUEUE"` when the extension files of iptables are missing.
Both count as an accept, because a program decides about the packet.
Without these files, nftables 1.0.6 of Debian 12 and 1.0.2 of Ubuntu 22.04 print no target at all.
The helper cannot tell such a rule from one that only counts packets, so it does not see that the rule can let a packet in.

*   **Unit.** `ss --cgroup` prints the path of the control group that opened the socket.
    The unit is the outermost part of that path that ends in `.service`, `.socket` or `.scope`, so a service cannot take another name with a folder of its own.
    A socket that systemd opened for a socket unit has the name of that unit: port 22 of Ubuntu 24.04 has `ssh.socket`.
    This needs a kernel that lets systemd load a BPF program for control groups.
    Without it, such as in some containers, systemd opens the port in its own control group and the unit is `init.scope`.
    `firewall-unexpected-listener` then gives a false finding for the port.
    The unit is `-`, "service unknown", in these cases:
    *   The path has no unit, or `ss` prints no path.
    *   `ss` finds no folder for the control group, because the unit has ended or because another folder went away while `ss` looked.
        The helper then runs `ss` again, at most 3 times in all, and keeps the units that an earlier run found.
    *   `ss` has no `--cgroup`, as on Ubuntu 20.04, where every unit is `-`.
    A socket of the kernel, such as the one of WireGuard, has the unit that made it, for as long as that unit has a control group.
    Nothing tells it from a socket of a program.
    So `firewall-unexpected-listener` does not find WireGuard from `systemd-networkd.service`, or from `networking.service` while its control group exists, because it expects both units.
*   **Ruled.** An accept that an input base chain reaches names the port for that protocol, by a value, a range, a set or a verdict map, and can let in a new packet from another interface than `lo`.
    The value is `yes` only when such an accept is there for each address family that the socket serves, so a rule for IPv4 only does not rule the port of an IPv6 socket.
    The addresses `*`, `[::]` and an IPv4-mapped address count for both families.
    A port match that covers more than half of all ports names none.
    So the table of `firewall_restrict_port`, which accepts every port but one, does not make every port ruled.
*   **Manager.** `ufw` when an input base chain leads to `ufw-before-input` or `ufw6-before-input` and that chain has a rule.
    A disabled ufw leaves the chain empty.
    The chain `INPUT` that ufw writes for IPv6 with `IPV6=no` belongs to ufw too.
    `firewalld` when the table `inet firewalld` has an input base chain.
    `nftables` when another input base chain has `policy drop` or reaches an accept, a table of Seawall included.
    A chain that only drops or rejects, such as that of fail2ban, is no manager.
    Two or more give `mixed`.
*   **Policy.** `drop` when IPv4 and IPv6 each have an input base chain with `policy drop` that no broad accept opens.
    An accept is broad unless one of these matches narrows it: a source address, a multicast or broadcast destination, a destination port match of at most half of all ports, a protocol other than TCP and UDP, the interface `lo` alone, or a `ct state` with neither `new` nor `untracked`.
    The source address of a concatenation narrows it too, and its other fields do not.
    No other match narrows an accept, and nor does a negated one.
    Accepts that only a source address or a destination port narrows are also judged together, for TCP and for UDP: they are broad when they let every source address reach more than half of all ports.
    So `tcp dport 0-32767 accept` with `tcp dport 32768-65535 accept` is broad, and so are two accepts that each take half of the source addresses.
    An accept of everything on an interface other than `lo` is broad, because the helper cannot tell a VPN interface from a public one.
    firewalld has `policy accept` and ends in a reject, so it gives `accept`.
*   **`loopback_guard`.** `yes` when, for IPv4 and for IPv6, an input base chain drops all of `127.0.0.0/8` or `::1` before an accept opens the guard.
    The drop counts only when it has no match but the source and an interface other than `lo`.
    The end of a chain with `policy drop` counts as the drop.
    An accept opens the guard when it takes new TCP or UDP packets that can have a loopback source and come from another interface than `lo`.
    An accept to a multicast address or of a DHCP client reply does not open it, because ufw has both before the rules that a person adds.
    So such packets can come in with a forged loopback source when the value is `yes`.
*   **`ssh_limit`.** `yes` when ufw is active, at least one address family has a limit rule for TCP port 22, and each other family has one too or lets in no new connection to TCP port 22 except from `lo`.
    A limit rule leads to `ufw-user-limit` or `ufw6-user-limit` and matches only TCP, the port, `ct state new` and `recent`.
    A rule for one source or one interface limits only some connections and does not count.
    An accept of TCP port 22 before the rule makes the value `no`, unless it has a source match, which is an exemption that a person chose.
*   **`loaded`.** The table `inet <name>` has an input base chain with at least one rule.
    The file `<name>.nft` gives the name, `seawall-<plan id>`, and the helper does not read its content.
    Another file name is left out, and an absent folder gives `none`.
    A link in place of the folder exits 1.

Rules that ufw loads through `iptables-legacy` are not in `nft list ruleset`, so the manager is `none` and the policy `accept`.
A filter outside nftables, such as a cloud firewall, is not seen.

`iptables-legacy` is the default of Ubuntu 20.04.
Most checks then err towards a finding, but two can be `clean` by mistake: `firewall-ufw-rate-limit`, when such a ufw does not limit SSH, and `firewall-one-manager`, when such a ufw stands beside another manager.
So neither check can list `ubuntu 20.04` before the helper detects legacy rules, for example by giving an uncertain manager.

### The scan

The fact `scan` walks the local file systems once and collects every class on the way.
The module `crates/helper/src/scan.rs` holds the walk, and `crates/protocol/src/facts/scan.rs` the form of its value.
The root service of the reads runs it, because the file reader does not see `/home`, `/run` and `/tmp`.
The classes print in this order:

*   `setuid <mode> <owner> <group> <package or none> <verified, modified or unknown> <path>`: a regular file with the setuid or setgid bit.
    "The package of a setuid file" below defines the two words.
*   `world_writable <mode> <owner> <group> <path>`: a regular file writable by others.
*   `sticky_missing <mode> <owner> <group> <path>`: a folder writable by others without the sticky bit.
*   `unowned <uid> <gid> <path>` and `unresolved <uid> <gid> <path>`: an entry of any type whose owner or group has no name.
    "The names of the owners" below tells the two apart.
    The `unowned` check is `check_failed` with `owner_lookup_failed` when only `unresolved` lines remain.
*   `log_file <mode> <owner> <group> <path>`: a regular file under `/var/log/` whose mode is wider than 0640, except `/var/log/wtmp`, `/var/log/btmp` and `/var/log/lastlog`, whose modes the login tools need.
*   `system_program <mode> <owner> <group> <path>`: a regular file under the folders of the glob id `bin_dirs` that group or others can write, or that root does not own.
*   `system_library <mode> <owner> <group> <path>`: the same under the folders of `lib_dirs`.
*   `home_file <kind> <mode> <owner> <path>`: a file directly in a home folder.
    The kinds `netrc`, `rhosts`, `shosts` and `forward` are `.netrc`, `.rhosts`, `.shosts` and `.forward`, whatever they are except a folder.
    The kind `dotfile_writable` is a start file of a shell, such as `.bashrc`, that others can write.
    The home folders are those of `/etc/passwd` except `/`, after links, and each folder directly in `/home`.
*   `unread <path>`: a folder, a mount or an entry that the walk did not read, although a file of a class can be there.

An owner or a group with no name prints as its number.
A path prints as every other fact prints one: the backslash and each byte that is not `!` to `~` is a backslash and three octal digits.
So each path is one word, no name can look like another line, and two odd paths stay apart.

**The mounts.** The helper reads `/proc/self/mountinfo` and walks `/` first, whatever its type, then the other mounts in the order of that file.
It walks a mount whose type is `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `f2fs`, `zfs`, `tmpfs` or `vfat`.
A bind mount and a file system that is mounted twice are walked under each of their paths.
The classes `log_file`, `system_program`, `system_library` and `home_file` depend on the path.
Each line is about a path, so a file has a line under each of its paths.
`count` counts these lines.
Two mounts can show the same file with other owners, or with other rules about who can use it.
So no line stands for another path.
Two hard links of a file are two paths too.

The helper uses the other paths that mounts give a file for two questions only.
It finds them from the device and the root folder of each mount, also in an excluded path:

*   A setuid file has the package of the first of its paths that a package lists, its own path before the others.
    So a second path never shows a program of a package as one without a package.
*   An id of a dynamic user is not reported when another path of the file is in a folder of these users.
    This does not hold when one of the two mounts is idmapped, because such a mount shows other ids.

Network, kernel and image file systems are left out, so a `complete` scan says nothing about their files.
The scan names these mounts in a section of their own after the last class:

*   `left_out <path>` for each named mount, then `count left_out <n>`, the number of all of them.
    The section is always there.
    `left_out` is no class, so no check can read it with `scan_class`.
*   A mount in an excluded path, and one below a named mount, is not named.
*   A kernel file system, such as `proc`, `sysfs`, `devtmpfs` or `cgroup2`, has no name at its usual place.
    At any other place it is named, because root can hide an ordinary folder below it.
    The usual places are `/proc`, `/sys` and `/dev`, and the folders below them that the scan does not read.
    The scan reads a `tmpfs` there, such as `/dev/shm`, so it names a kernel file system in one.
*   Some folders on a file system that the scan reads are usual places too, each for its own type.
    Below `/run`, they are each name directly in `/run/netns`, `/run/docker/netns` and `/run/snapd/ns` for `nsfs`, and `/run/rpc_pipefs` for `rpc_pipefs`.
    With the first version of control groups, `/sys/fs/cgroup` is a `tmpfs`, and each name directly in it is usual for `cgroup` and `cgroup2`.
    In a container, `/dev` is a `tmpfs`.
    The devices and the terminals that LXC, LXD and Incus mount there are usual, such as `/dev/pts`, `/dev/null`, `/dev/lxc/tty1` and `/dev/tty1`.
    If nesting is on, `/dev/.lxc/proc` is usual for `proc`, and `/dev/.lxc/sys` for `sysfs`.
    `systemd-nspawn` can make `/sys` a `tmpfs`.
    It mounts parts of `sysfs`, the `selinuxfs` and the control groups there, and these places are usual.
    If another container manager mounts a kernel file system at a place that is on no list, the scan names it.
    The lists are `KERNEL`, `USUAL` and `USUAL_ON_READ` in `crates/helper/src/scan/mounts.rs`.
*   Another mount at or below `/proc` or `/sys` is named only on a file system that the scan reads.
    At every other place, a type that is on no list is named.
*   A `ramfs` can hold ordinary files, so it is named, except directly in `/run/credentials`, where systemd puts credentials.
*   `/dev` is a `devtmpfs`: the scan does not look into it and does not name it.
    So nobody hears of an ordinary file there.
*   `squashfs`, `iso9660` and `overlay` come last, because snaps and containers bring many of them, and the first few names are the ones that a person reads.
*   At most 64 paths and 8 KiB of these lines print, and the count shows the rest.
    `valid_scan` refuses more, so a server that somebody took over cannot fill the record or an answer.

A value without the section has the reason `unexpected_value`, and is never `clean`.

These mounts are `unread`:

*   A mount of a listed type that cannot be opened, that another mount covers, or that lies below a mount where a look can hang.
    A covered `tmpfs` is not `unread` when the walk reads the mount that covers it.
    Debian 13 has a `tmpfs` at `/tmp`, and a disk that is mounted there later covers it.
    The files in the `tmpfs` then have no path in the mounts of process 1, and a `complete` scan says nothing about them.
    A container or a service with its own mounts can still have the `tmpfs` at a path.
    A program that had one of the files open still reaches it.
    The files come back when root unmounts the disk, and a restart removes them.
    A covered disk stays `unread`, because its files outlive a restart.
    A mount that the same folder covers is `unread` only when one of the two is idmapped.
*   A mount of another type on a block device, except `squashfs` and `iso9660`, and any `bcachefs`: a local disk that nobody read.
*   An `autofs` mount with nothing mounted on it, outside `/proc` and `/sys`.
*   A FUSE mount, of the type `fuse` or `fuse.<name>`, outside `/proc` and `/sys`.
    An account without root can put one on a folder of its own and so hide the local files below it.
*   A path where process 1 has another device or folder mounted than the helper sees, unless its type there is left out.
    A mount that is idmapped for only one of the two counts as another one.
    When the mounts of process 1 cannot be read, `/proc/1/mountinfo` is `unread`.

**The path guard.** A look at a path can start an automount, or wait for a server that is gone, and no time limit ends such a call.
So the walk never looks at a path at or below a mount that is neither of a listed type nor `proc`, `sysfs`, `devtmpfs`, `overlay` or `squashfs`.
The same guard comes before each look at a home folder, at the database of dpkg and at the files that `dpkg` opens, with their links followed one name at a time.
It does not cover a mount that appears after the helper has read the list, or a server mount below the programs, the libraries or `/etc`.

**The walk.** The helper opens folders only, with no link on the path and no mount crossed.
It takes the metadata of a folder from its descriptor, and that of any other entry without following a link.
An entry that goes away during the walk is no error.
Neither is a mount that is gone: when its folder is missing, the helper reads the list of the mounts again, and the mount is `unread` only when it is still there or at another path.
When an answer came from another path of a file, the helper reads the list once more after the walk.
The mount where the walk met the file is `unread` when it changed or ended, or when the mount of the other path did.
A list that cannot be read counts as a change.
It lowers its CPU priority to the lowest with `setpriority` and its I/O class to idle with `ionice` [Assumption A10].

**The package of a setuid file.** The package is the one whose `/var/lib/dpkg/info/*.list` has the path, such as `passwd` or `libc6:amd64`.
Where `/bin`, `/sbin` or a `/lib` folder is a link to its folder in `/usr`, a listed `/bin/su` is `/usr/bin/su`.
The helper runs `dpkg --verify <package>` once for each owning package, at most 64, for at most 60 seconds each:

*   `modified`: `dpkg` says that the content of the file differs.
*   `verified`: `dpkg` exits 0 and does not name the file, and the `.md5sums` file of the package has the file.
    `dpkg` says nothing about a file without a checksum, so its silence alone proves nothing.
*   `unknown`: everything else, such as a file of no package, a failed or late `dpkg`, and a package after the 64th.

`dpkg --verify` opens the files of the package through their links.
So it does not start for a package with a path that the path guard stops, or with a link that has no end.
Neither side of a diversion of `/var/lib/dpkg/diversions` is ever `verified`.
When that file cannot be read, no file is.

**The names of the owners.** The static helper has no name service, so for an id that is not in `/etc/passwd` or `/etc/group` it asks `/usr/bin/getent passwd <uid>` or `getent group <gid>` once, at most 256 ids [Assumption A11].
An id is unknown when `getent` exits 2 and `/etc/nsswitch.conf` names only `files`, `compat` and `systemd` for that database.
`getent` exits 2 also when a directory service is down, so with another source the id has no answer.
An entry is `unowned` when one of its two ids is unknown, and `unresolved` when one has no answer and none is unknown.
After 30 seconds of questions with no answer, `getent` is asked no more.
The ids of dynamic users, 61184 to 65519, are not reported below `/var/lib/private`, `/var/cache/private` and `/var/log/private`, because they have no name while the service does not run.

**Order and limits.** For each class, the helper prints at most 2000 lines, then `count <class> <n>` and `sha256 <class> <hex>` over every line of the class, each with its line feed, in the order of the walk.
A class also has a tenth of the bytes of the answer.
Within `setuid`, the files without a package have at most half of the room, and those of them that root does not own at most a quarter.
Within `home_file`, each kind has a fifth.
So the files of one user cannot push out another class, the setuid file of a package or of root, or another kind of home file.
They can push out other lines of the same class, and `count` then shows that lines are missing.
A check on a field of the lines is never `clean` when `count` is larger than the number of printed lines.

The last line is `complete`, or `incomplete` with the first of these reasons that holds:

1.  `deadline`: the scan did not end within 240 seconds, the time of its programs and of the file lists of dpkg included.
2.  `unreadable`: the class `unread` has a line.
3.  `output_limit`: a line did not print because of the bytes of its class.
    A line that is left out for the 2000 does not count here.

A folder whose name does not fit into the 64 MiB for the names that wait, and a path over 4,095 bytes, are `unread`.
The fact cannot be read when `/etc/passwd`, `/etc/group`, the list of the mounts or the file lists of dpkg cannot be read, or when the file lists have more than 256 MiB.
It cannot be read on a system outside the Debian family.

**A late scan.** The root service gives a scan 240 seconds, and the check service waits for it until 400 seconds after the start of the batch.
The facts before the scan have 120 seconds together ("Batched reads"), so the scan has its whole time after them.
One case remains: a program that the check service runs itself, such as `ss`, has no time limit.
When it hangs, the facts after it and the scan are lost, and the gateway keeps the entries that arrived.
A lost scan is a failed read, never `clean`.

**Excluded paths.** `scan_exclude` of a target in the scope file is a list of 0 to 16 absolute paths, such as a large data volume.
`crates/gateway/src/scope.rs` checks it with the argument form of the fact, and the error names the target and the bad path or the number of paths.
The gateway passes the paths as the `scan` argument, in the batch of a run and in the single read of `fix_plan`.
The `read` line and the entry of the read in the `check` line record them as `argument`.
The helper opens nothing in an excluded path, and a mount there has no line.
`dpkg --verify` is the exception: it opens the files of a package with a setuid file wherever they are, also in an excluded path.
An excluded path that is a link leaves out nothing below its target, except the lines of the class `home_file`.
When the link leads to a home folder in another place, or to the folder that holds it, the helper does not follow it.
The files of that home folder then get no `home_file` line.
A clean result still names the link, because its words come from `argument`.
So the documents ask for the real path.

A file that a run left out is not a solved finding.
So a declined item gets no `not_changed_by_seawall` entry when its path is an excluded path of that run or a mount in `left_out` of the line, or below one.
When the line has `left_out_more`, no missing item gets one.
In a check of the class `home_file`, no declined item gets one while the target excludes a path, because the line does not say where a link leads.
That rule does not hold for `left_out`, because with it, a server with a snap never gets an entry for a home file.
So a file whose folder moved to a network mount, with a link at its old path, still gets the entry.
The other readers of the record, which are `report`, `status`, `retest` and the page, compare no items of two runs.
They take the state of the check, and `clean` covers only the files outside the excluded paths and the mounts in `left_out`.
So each of them names these folders beside `clean`, such as `clean, without /srv/data`.
`LeftOut` in `crates/checks/src/left_out.rs` makes these words for the command line, the gateway and the page.
It shows at most three folders and the number of the others, and it never shows a path that is not in the form of the helper.
The state and the exit code stay the same.
A check that `retest` runs because of an earlier finding stays in the re-test after such a `clean` line.

**States.** A check reads one class of the scan, which `scan_class` of its area file names ("Check format").
`ScanClass` in `crates/protocol/src/facts/scan.rs` reads the class from the value.
The first case that holds gives the state:

1.  A printed line meets the comparison: `finding`, whether the scan was complete or not.
2.  The class is `unowned`, and the class `unresolved` has a line: `check_failed` with `owner_lookup_failed`.
3.  `count` of the class is larger than the number of its printed lines, or the scan is `incomplete` with `deadline` or `unreadable`: `not_checked` with `scan_incomplete`.
    With `output_limit`, the scan read everything, and only a class without all its lines is not whole.
4.  The comparison reads the state field of `setuid`, and a printed line has `unknown`: `not_checked` with `scan_incomplete`, because nobody compared that file with its package.
5.  In every other case: `clean`.

When another read of the check fails too, the reason of that read comes first.
A finding can lack items when case 2, 3 or 4 also holds.
The gateway then does not take an item that is missing from it for a solved one.

**What a line says of the scan.** A line of the record keeps only the first 16 KiB of a value, so the end of the scan and the counts can be missing there.
So the entry of the scan in `results` of a `check` line has the object `scan`:

*   `class`: the class that the check reads.
*   `end`: `complete`, or the reason `deadline`, `unreadable` or `output_limit`.
*   `lines` and `count`: the number of printed lines of the class, and of all its lines.
*   `unknown`, for `setuid` only: the number of printed lines with the state `unknown`.
*   `unresolved`, for `unowned` only: the number of all lines of the class `unresolved`.
*   `left_out`: the paths of the mounts that the scan did not look into, or `[]`.
*   `left_out_more`: the number of the mounts that the scan counts and does not name, only above 0.

A failed read has no such object.

The range case `scan` requires `complete` on a machine with 200000 planted files.

### Step types

Each new step type follows the base design's `apply` order, with the signature first: check the input, check the signed plan, refuse a plan id with a saved state or a loaded timer, check the allow file and the precondition, refuse a busy object, save the prior state, schedule the reverse, perform the step through a no-follow descriptor, check that it took effect, and restore when it did not.
A file that a step writes has `seawall` and the setting id in its name, so an operator can tell it apart and `seawall uninstall` can list it.
Every step type is guarded ("The lock-out guard on every step").

| Step type | Argument | What it does | Saved prior state | Reverse | Status |
| --- | --- | --- | --- | --- | --- |
| `sshd_set` | Table `sshd_settings` | Writes `/etc/ssh/sshd_config.d/00-seawall-<keyword>.conf` with one line, runs `sshd -t`, checks `sshd_option`, reloads `ssh` as the base design does | The file's bytes, device and inode, when it existed | Puts the bytes back or removes the file, `sshd -t`, reload | not built yet |
| `sysctl_set` | Table `sysctl_settings` | Writes `/etc/sysctl.d/zz-seawall-<key>.conf`, sets the running value, checks `sysctl` and `sysctl_persisted` | The running value, and the file when it existed | Restores the file and the running value | not built yet |
| `config_set` | Table `config_settings`: the configuration file, then the setting, for example `journald Storage-persistent` | Drop-in files (`pwquality`, `journald`, `coredump`, `timesyncd`, `limits`): writes `<folder>/zz-seawall-<setting id>.conf`. Files without a drop-in folder (`login_defs`, `useradd_defaults`, `faillock`, `auditd`): replaces the key's active lines with one line in place of the first, or appends it. Then the table's after-action: `systemctl restart systemd-journald.service`, `systemctl restart systemd-timesyncd.service`, for `auditd` `systemctl kill --signal=SIGHUP auditd.service`, which makes `auditd` reread its file (the range logged `DAEMON_CONFIG ... state=changed` on both images, in `auditd-sighup.max-log-file-changed`, while `systemctl reload auditd.service` fails there with "Job type reload is not applicable", and `auditd.service` refuses a manual stop), or nothing | Drop-in: the file when it existed. Line: the whole file's bytes, device and inode | Drop-in: restore or remove. Line: when the file's bytes are those the step wrote, puts the saved bytes back, otherwise exit 2 | not built yet |
| `sudo_default_set` | Table `sudo_settings` | Writes `/etc/sudoers.d/zz_seawall_<setting>` (0440) with one `Defaults` line, `visudo -cf` on it, then `visudo -c` | The file when it existed | Restores or removes, `visudo -c` | not built yet |
| `file_restrict` | Table `paths` | Clears the mode bits outside the entry's maximum mode and sets the entry's owner and group | Mode, owner, group, device, inode | Restores them when device and inode match | not built yet |
| `glob_restrict` | Table `globs` | The same for each match | The same for each file | The same for each file that still matches | not built yet |
| `kmod_disable` | Table `modules` | Writes `/etc/modprobe.d/zz-seawall-<module>.conf` with `install <module> /bin/false` and `blacklist <module>`, and unloads the module when it is loaded and unused. Refused (exit 1) when it is in use | The file when it existed, and whether the module was loaded | Restores or removes the file, then loads the module when it was loaded | not built yet |
| `service_disable` | Table `units_disable` | `systemctl disable --now` and `systemctl mask` of the entry's units | Each unit's unit file state and active state | `unmask`, then `enable` and `start` as they were | not built yet |
| `service_enable` | Table `units_enable` | `systemctl enable --now`. Refused when a unit that the entry names as conflicting is active | Unit file state and active state | `disable` and `stop` as they were | not built yet |
| `audit_rules_add` | Table `audit_rulesets` | Writes `/etc/audit/rules.d/zz-seawall-<ruleset>.rules`, runs `augenrules --load`, checks `audit_ruleset`. Refused when `auditd` is not active, when the loaded rules are immutable (`-e 2`), or when the loaded rules differ from the rules that `augenrules` loads from `rules.d`, because `augenrules --load` replaces the whole loaded set | The file when it existed | Removes or restores it, `augenrules --load` | not built yet |
| `account_lock` | The base design's account list | Unchanged | Unchanged | Unchanged | built |
| `account_lock_empty` | Free account name, gated | `passwd -l`. Only for an account whose password field the helper reads as empty, never `root` or a Seawall account | The empty state | `passwd -d` | not built yet |
| `account_nologin` | Free account name, gated | `usermod -s /usr/sbin/nologin`. Only for an account with a UID below `UID_MIN`, not `root`, `sync`, `shutdown`, `halt` or a Seawall account, whose shell is not `nologin` or `false`. Its checks are `strict` only | The prior shell | `usermod -s` of the prior shell | not built yet |
| `logfile_restrict` | Free path, gated | Clears group write and every bit for others. Only for a regular file of the form `^/var/log/[A-Za-z0-9._/-]{1,200}$` without `..` and with no empty and no `.` component, not `wtmp`, `btmp` or `lastlog`, opened with no-follow at every folder, with one hard link (`st_nlink` is 1) | Mode, device, inode | Restores the mode when device and inode match | not built yet |
| `firewall_default_drop` | 0 to 64 TCP ports and 0 to 64 UDP ports, each list comma-separated or `-` | Adds the nftables table `inet seawall-default`: an input chain of policy drop that accepts loopback, `established` and `related`, ICMP and ICMPv6 neighbour discovery and errors, DHCPv4 client replies (UDP from port 67 to port 68), DHCPv6 client replies from `fe80::/10` (UDP 547 to 546), and the listed ports, and drops loopback addresses from other interfaces. Refused when ufw or firewalld is active, when the table exists, or when a port that `sshd -T` listens on is missing from the TCP list. Writes the table to `/etc/seawall-target/nftables/seawall-default.nft` too | None to keep: the table and the file did not exist | Deletes the table and the file | not built yet |
| `firewall_restrict_port` | The base design's | As in the base design. Also writes its table and a mark to `/etc/seawall-target/nftables/`: `confirm` writes them, or `apply` when the step has no guard delay | The table name. The file is built from the saved step | Removes the mark, the file, then the table | built |
| `mount_option_add` | Table `mounts`: the mount point, then `nodev`, `nosuid` or `noexec`, for example `tmp nodev` | Writes a drop-in for the mount unit with the next-boot options plus the new one, `systemctl daemon-reload`, `mount -o remount,<option>`. Ships only if A2 holds | Whether the drop-in existed, the running options | Removes the drop-in, `daemon-reload`, `mount -o remount` with the opposite option (`dev`, `suid` or `exec`) when the running options did not have the new one | not built yet |
| `ssh_disable_password_login` | None | Unchanged | Unchanged | Unchanged | built |

**Staging.** `crates/protocol` declares each step type and its tables, with `IMPLEMENTED_STEPS` listing those that the helper performs.
Until a step type is in that list, `StepType::implemented` does not give it, so every part that takes a step type by its name refuses it as an unknown one: the helper with exit 64, the executor with `malformed_request`, and the plan block with `plan_malformed`.
The area-file loader refuses it too, except `sshd_set`, `config_set` and `sudo_default_set` with their `setting`, `service_disable` and `service_enable` with their `unit`, `file_restrict` with its `path`, `glob_restrict` with its `glob`, `sysctl_set` with its `setting`, `kmod_disable` with its `module`, `audit_rules_add` with its `ruleset`, `account_lock_empty`, `account_nologin` and `firewall_default_drop`.
`Check::plan` returns no plan for such a check: `fix_plan` writes the check line of the finding, then refuses with `fix_not_yet_available`, with the check line in `lines` and the advice of the finding in `detail`.
`retest` selects such a finding while it is open, as a human-only one, so a fix by hand closes at the next re-test.
A step type joins the list in the same change that implements it, with its recipe in `crates/protocol/src/recipe.rs` ("The Rust helper").

**Tables.** `crates/protocol/src/tables.rs` holds the name of each table entry, with its worst effect as a doc comment.
The macro `table!` turns that comment into the text that the program shows, so the source and the fix card cannot differ.
An entry without a comment does not compile, and a test fails when a text is empty, holds Markdown or is longer than 25 words.
An entry of `config_settings` and of `mounts` is a pair of words, so a pair that is not in the table, such as `var noexec`, is refused.
`PATH_FILES` holds the paths of `paths` and `GLOB_PATTERNS` the patterns of `globs`, for each family, which `file_meta` and `glob_meta` read.
`PATH_FILES` also holds `aide_db`, `at_allow`, `hosts_equiv`, `sendmail` and `shosts_equiv`, which a check reads and no step type changes.
For `aide_db`, the helper takes the path that `dailyaidecheck` uses: the first `database_in` line with a `file:/` path in the file that `CONFIG` in `/etc/default/aide` names.
Without such a line, it is the path of the table.
The other values (maximum modes, owners, groups, unit names, configuration lines) come with the code that performs their step type.
The fix card shows the worst effect of the entry that the plan names.
`StepType::worst_effect` finds it with the words of the step, and gives one text for a step type without a table.
The Fix column of [check_library_catalogue.md](check_library_catalogue.md) names every entry, and `crates/protocol/tests/tables_tests.rs` keeps the two equal.
Examples:

*   `sshd_settings`: `permitrootlogin-no`, `permitemptypasswords-no`, `hostbasedauthentication-no`, `ignorerhosts-yes`, `permituserenvironment-no`, `x11forwarding-no`, `allowtcpforwarding-no`, `maxauthtries-4`, `maxsessions-10`, `maxstartups-10-30-60`, `logingracetime-60`, `clientaliveinterval-300`, `clientalivecountmax-1`, `x11uselocalhost-yes`, `loglevel-verbose`, `usepam-yes`, `gssapiauthentication-no`, `banner-issue-net`, and `ciphers-no-weak`, `macs-no-weak` and `kexalgorithms-no-weak`, which remove weak algorithms with the `-` prefix [Assumption A5].
*   `sysctl_settings`: the IPv4 and IPv6 redirect, source-route, forwarding, martian-logging, reverse-path, SYN-cookie, broadcast-ICMP and router-advertisement keys, and `kernel.randomize_va_space`, `kernel.yama.ptrace_scope`, `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden`, `fs.suid_dumpable`, `fs.protected_hardlinks`, `fs.protected_symlinks`, `fs.protected_fifos`, `fs.protected_regular`.
*   `units_disable`: `apport`, `autofs`, `avahi`, `bluetooth`, `chrony`, `ctrl-alt-del`, `cups`, `dhcp-server`, `dns-server`, `dnsmasq`, `ftp-server`, `inetd`, `journal-remote`, `kdump`, `ldap-server`, `mail-imap`, `nfs-server`, `nis-server`, `rpcbind`, `rsync-server`, `samba`, `snmp`, `systemd-timesyncd`, `telnet-server`, `tftp-server`, `web-proxy`, `web-server`, `x-display-manager`.
    An entry is a name of its own, not a unit name: `dhcp-server` stands for the units of each DHCP server package.
    `chrony` and `systemd-timesyncd` are there for a second time daemon.
    The units of `ssh`, `systemd-*` except those of `systemd-timesyncd` and `journal-remote`, `cron` and `seawall-*` are never behind an entry.
*   `modules`: `cramfs`, `freevxfs`, `hfs`, `hfsplus`, `jffs2`, `udf`, `usb-storage`, `dccp`, `sctp`, `rds`, `tipc`, `squashfs`.
    `squashfs` and `udf` are `strict` only, and `kmod_disable` refuses `squashfs` while `snapd.service` is active, because snaps mount it.
*   `audit_rulesets`: `time-change`, `identity`, `system-locale`, `mac-policy`, `logins`, `session`, `perm-mod`, `access`, `mounts`, `delete`, `sudoers`, `sudo-log`, `modules`, `cron`, `journal`, `perm-tools`, `priv-standard`.
    `priv-standard` covers the standard paths of privileged commands that exist on both distributions.
    A ruleset of each target's own setuid files is not a table entry, and its check is human-only.

### The lock-out guard on every step

In the base design, two step types carry a guard delay, and a reboot cleared their change because it lived only in the running state.
With the check library, step types write files that a boot reads (`sysctl.d`, `modprobe.d`, `sshd_config.d`, the firewall files), and several can cut the tool's way in: SSH, PAM through `faillock` and `login.defs`, `sudo`, the shadow file through `file_restrict`, mounts.
`firewall_restrict_port` needs no boot-time reverse, because only `confirm` writes its file.
For the others:

*   **Every `apply` takes a guard delay** (30 to 3600 seconds, the base design's `guard_delay_seconds`), and the helper starts the transient reverse timer for every step type.
    The gateway sends `confirm` after the health checks pass, as it does for the base design's two guarded steps.
*   **`helper/seawall-guard.service`** is installed with the helper.
    It is a static unit, `DefaultDependencies=no`, `After=local-fs.target`, `Before=sysinit.target systemd-sysctl.service systemd-modules-load.service ssh.service seawall-firewall.service` [Assumption A1], and runs `seawall-helper reverse --boot`.
    That form reverses every saved state that has no confirm marker, newest first, and leaves the `reverse-failed` marker for any it cannot reverse.
    So a change that was applied but not confirmed before a reboot is gone before SSH, the kernel settings, the module rules or the firewall files take effect.
*   The executor can send `reverse --boot` too, through the existing `reverse *` rule.
    Its worst effect is to reverse unconfirmed changes, which the executor can already do one by one.
*   A confirmed change stays across a reboot.
    That is the fix's purpose.

### The firewall boot unit

`helper/seawall-firewall.service` (Q5), installed with the helper, loads the file of each confirmed plan in `/etc/seawall-target/nftables/` at boot.
It has `After=nftables.service`, so it loads after `nftables.service` flushes the ruleset at boot, and `ReloadPropagatedFrom=nftables.service` with an `ExecReload=` that loads the files again [Assumption A9].
It is a oneshot unit with `RemainAfterExit=yes` and `DefaultDependencies=no`.
It starts before the network services, waits for no mount, and holds only `CAP_NET_ADMIN`.
A system call outside `SystemCallFilter=@system-service` gets `ENOSYS` (`SystemCallErrorNumber=`) and does not kill the helper.
The first libseccomp of Ubuntu 20.04 does not know `openat2`, so the filter refuses it there, and the helper then opens files the second way ("The Rust helper").

*   **It waits for no mount.** A mount can need the network, and a unit that waits for such a mount and comes before the network is an ordering cycle.
    systemd breaks a cycle by dropping a start job, such as the one of `network.target`.
    So the unit has no `RequiresMountsFor=` and no `ReadWritePaths=`, names no path in `/var`, and has no order after ufw or firewalld, which wait for the local mounts.
    Everything that it reads is in `/etc` and `/usr/local`.
    The helper refuses a firewall step on a target where `/usr/local/sbin` or `/etc/seawall-target/nftables` is on a mount of its own, because the load fails at boot there.
*   **It names the network services.** Its `Before=` lists `systemd-networkd`, `NetworkManager`, `networking`, `connman`, `dhcpcd` and `wicked`, and not `network-pre.target`.
    ufw and firewalld come before that target and wait for the local mounts, so they make a cycle with a local bind mount of a network folder, with no Seawall unit too.
    With the unit before `network-pre.target`, systemd dropped `ufw.service` more often in that cycle.
    A network service outside the list can start before the load, and the operator adds it with a drop-in.
*   **No dependency on `nftables.service`.** `After=` is only an order.
    On Debian 12, Ubuntu 22.04 and Ubuntu 24.04, `firewalld.service` has `Conflicts=nftables.service`.
    With `PartOf=nftables.service` on the unit and both services enabled, systemd did not start `firewalld.service` at boot there, in none of 15 container boots.
    Without it, `firewalld.service` started in each boot, and the confirmed tables were there before it.
    So the drop-in loads the tables after a restart, and the unit has no `PartOf=`, `BindsTo=` or `Requires=` on that service.
*   **No `PrivateDevices=`.** systemd makes a `/dev` of its own for it, and so early in the boot that failed in some boots, with status 226.
    The helper then did not run.
    `DevicePolicy=closed`, `BindReadOnlyPaths=/dev` and `NoExecPaths=/dev` refuse the devices and make `/dev` read-only and without programs.
    The names of the devices stay visible to the unit.
    The rest of what `PrivateDevices=` does comes from `CapabilityBoundingSet=` and `SystemCallFilter=`.
*   **No `PrivateTmp=`.** It adds an order after `local-fs.target`, and so after every local mount.
    `ProtectSystem=strict` keeps `/tmp` read-only for the unit.
*   **Only a confirmed table loads.** `load-tables` reads the mark beside each table file, and "The helper" in [seawall.md](seawall.md) gives the rule.
    It never looks at the saved state, so a `/var` that is mounted late, that fails or that somebody emptied changes nothing.
    `reverse` needs the saved state in `/var/lib/seawall-target/firewall/<plan id>`, and `helper/install.md` gives the removal by hand for a plan that lost it.
*   **The loader is a mode of the helper.** The unit runs `seawall-helper load-tables`, not `nft -f` in a shell line.
    So the load uses the helper's file access with no link on the path, its owner and mode checks, its table names and its lock.
    Each file belongs to the account of the firewall fix, so root compares its text with the one of the recipe first and gives `nft` no other text ("The service of the firewall fix" in [seawall.md](seawall.md)).
    The text goes to `nft -f -`, and the table must then be loaded.
    The mode looks at 256 table files at most, because that account can make any number of them and the network waits for the load.
    A file that fails does not stop the others.
    The mode then exits 1 with one line that names each table that is not loaded, with its port and the reason.
    The port comes from the table file, also from one that fails its checks, and is used in the line only.
    So another account that can change the file can put a wrong number there, and nothing else.
    For a folder that fails its checks, and after a wait for the lock that ended, the line names the tables with a file, at most 20 of them.
    It writes nothing and opens its lock read-only, because the root file system can be read-only at that point of the boot.
*   **A few new tries.** Another program can change the rules between the load of a table and the check after it.
    So when `nft` did not load a table, the mode loads every table again, at most 5 times in all, with 200 ms before each new try.
    It keeps its lock during the tries, and the shortest wait of another run, the one of `load-ruleset`, is 10 seconds.
    So 5 seconds after the start of its first pass over the tables, it starts no new load of a table in a new try.
    Without this limit, one table that `nft` always refuses makes a target with many tables hold the lock for five passes, and the stock command then opens every restricted port for a moment.
    The first pass always runs to its end, so every table with a good file gets a load.
    A try that the limit cuts short did not check every table, so the mode exits 1 and names the tables that the last whole pass or the cut one did not load.
    A file that cannot be used, a table with no mark, a bad folder and the lock get no new try, because another one gives the same answer.
*   **A load that fails shows.** After any exit of the helper but 0 in `nftables.service`, the drop-in `seawall.conf` restarts the boot unit.
    The restart runs after the action of `nftables.service` and loads once more.
    A failure that passed by then leaves the unit `active`, and one that lasts leaves it `failed`, so `systemctl --failed` and monitoring show it.
    A missing or killed helper ends the same way, but then no line names a table.
    The unit stays `failed` until its own next run loads every table.
    A later good load of `nftables.service` closes the port and does not clear the state, which is a stale alarm and never a hidden open port.
    One failure leaves no `failed` unit: the load of the drop-in succeeds, and the load that systemd passes on to the active unit after a reload fails.
    Only the reload job fails then, and the journal and the check name the table.
*   **A port whose table cannot load stays as the other rules leave it.** Seawall adds no rule that closes it.
    A file that another account can change cannot be trusted, and a rule made from it can close any port, SSH among them.
    Each table drops all input that it does not accept, so a wrong or partial one can cut the operator off from the server, and at a boot nobody is there to repair it.
    An open port is the state from before the fix, and the failed unit reports it.
    A table that is loaded stays loaded when a new load of it fails, until something flushes the rules.
*   **The operator's rules and Seawall's tables are one transaction.** `helper/nftables-seawall-ruleset.conf`, installed as `/etc/systemd/system/nftables.service.d/00-seawall.conf`, replaces the three commands of `nftables.service`.
    The start and the reload run `seawall-helper load-ruleset <file>`, and the stop runs `load-ruleset none`.
    The stock commands flush every table, so a restricted port was open until `load-tables` had run.
    A restart is a stop and a start, so the stop is replaced too.
*   **The text of `load-ruleset`.** The helper gives `nft -f -` the line `include "<file>"` and an empty line, or `flush ruleset` for `none`, then each confirmed table.
    It never edits the operator's file, and the `define` lines of that file work as before, and so do the `include` lines of a file directly in `/etc`.
    The empty line is needed, because a file with no line feed at its end breaks the next line.
    With it, a file that ends with an `include` line and no line feed loads, which `nft -f` refuses.
    A path that is there and is no regular file gives exit 1, because `nft` skips an `include` of a folder with no error.
    The path is absolute, has at most 255 characters and holds only `A-Z a-z 0-9 . _ / + @ : -`, so it can hold no quote and no pattern.
*   **An `include` outside `/etc`.** `nft` 1.1.3 of Debian 13 looks for a relative `include` in the folder of the file that `-f` names, then in `/etc`.
    The older releases look only in `/etc`.
    The text of `load-ruleset` comes on standard input, which has no folder, so `nft` finds no file or the wrong one in `/etc`.
    A pattern that matches no file is no error, so rules can be missing after an exit 0.
    So when the operator's file is not directly in `/etc`, the helper reads it before it takes the lock.
    It loads nothing when the file has any `include`, when a quote has no end or when it cannot read the file.
    It then names the line or the file and exits 1, and the stock command loads the file.
    An `include` with an absolute path counts too, because the file that it names can have a relative one.
    The helper does so on every release, because a target can get a newer `nft` later.
    An `nft -I` with the folder of the file is no way out: on the older releases, it also loads files that the stock command does not find.
*   **A closing `drop` rule.** In `load-ruleset`, each table ends with `add rule inet <table> input drop`.
    In a transaction that replaces the whole ruleset, the kernel can use a new chain a moment before its `policy drop` is in force.
    Loads without the rule let 45 connections through in 9,164 loads, and loads with it none in 10,598.
    The rule is there only until the next `load-tables`, which the drop-in runs right after it and which writes the table again without the rule.
    `apply` and the table files never hold the rule, and it does not change the result of `listening`.
*   **Loads in place.** Both modes give `nft` the line `flush table inet <table>` where the file has `delete table inet <table>`, so a loaded chain and its policy stay during the load.
    They do so only for a text that is whole: it has the two first lines and ends with the last `}` of the table.
    The flush form of a cut text empties a loaded chain, and the chain then drops all new traffic.
    `load-tables` gives `nft` the text with `delete table` when `nft` refuses the flush form, such as for a loaded chain with another priority.
    Neither mode uses a text that is not whole, because it is not the one of the recipe.
*   **The stock command is the fallback.** After any exit code but 0, the shell line of the drop-in runs the stock command, and the exit code of that command counts.
    This covers a helper that is missing, older, killed or hung, a lock that is held, and an error in the operator's file or an `include` in one outside `/etc`.
    So the service never loses the operator's rules because of Seawall, and the `load-tables` lines then bring the tables back.
    The load is a mode of the helper, and the shell only chooses the fallback: no code of the helper can handle a missing helper, and systemd has no "else" between two commands.
    When `nft` refuses the text, the helper checks each table alone behind `flush ruleset` with `nft -c`, and tries once more without those that fail.
    The flush is only in the check, and keeps a loaded chain with another priority from failing a good table.
    It says nothing about a table that it leaves out, because an exit code but 0 starts the fallback, and `load-tables` names the table right after it.
*   **Two drop-ins.** systemd reads drop-ins in the order of their names, so an `override.conf` of the operator comes after `00-seawall.conf` and wins.
    systemd runs every `ExecStart=`, `ExecReload=` and `ExecStop=` command, and one path cannot stand for two files.
    An operator whose service runs other commands, or more than one command for a start, a reload or a stop, leaves `00-seawall.conf` out, and the tables then load again after each action, with a moment in between.
    The same holds for a file whose path has a character that `load-ruleset` does not take, and for a file that is not directly in `/etc` and has an `include`.
    For this reason, `apply` and `confirm` do not require that drop-in: a refusal leaves the port open all the time.
*   **The operator's own path.** The shell line reads the path from `SEAWALL_RULESET`, and uses `/etc/nftables.conf` without it.
    It gives the helper the path with one `/` in front, so the word `none` in the variable never means the flush of the stop.
    The operator sets it in `/etc/systemd/system/nftables.service.d/seawall-path.conf`, which no install or upgrade step writes.
    The path fits only a service with exactly one command of each kind.
    It holds only the characters that `load-ruleset` takes.
    A file that is not directly in `/etc` has no `include`.
    systemd splits the value of `Environment=` at a space and replaces codes that start with `%`, before the shell line reads it.
    With a space or a `%` in the path, the helper and the stock command both get the wrong path, so the service fails without the operator's rules.
    [helper/install.md](../../helper/install.md) has the operator list every command in effect and compare them before each install and upgrade.
    Nothing reports a path that the operator changes in the unit alone later, or a command that the operator adds there.
    The service then still loads the old file, or does not run the new command.
*   **A second drop-in of `nftables.service`.** `helper/nftables-seawall.conf`, installed as `/etc/systemd/system/nftables.service.d/seawall.conf`, adds `ExecStartPost=`, `ExecReload=` and `ExecStopPost=` lines that run `load-tables` and restart the boot unit after a failure.
    After `load-ruleset`, they find the tables loaded and load them again in place.
    Without `00-seawall.conf`, or after its fallback, they end the gap.
    A stock stop of the service flushes every table, and so does the stop that a start of `firewalld.service` causes.
    `ExecStopPost=` also runs after a start that failed, such as one with a mistake in `/etc/nftables.conf`.
    The lines start with `-`, so an exit code of the helper or of `systemctl` never fails `nftables.service`.
    The restart has `--no-block`, because the unit comes after `nftables.service`, and a restart that waits for it never ends.
    With `--job-mode=fail`, systemd refuses the restart while a job that conflicts with it is queued, such as a stop of the unit or a shutdown, so it never cancels one.
    `systemctl stop nftables.service seawall-firewall.service` stops the boot unit first, so no stop job is left when the load of `ExecStopPost=` runs.
    If that load fails, the restart starts the boot unit again, and the unit is `failed` when its own load fails too.
    This is accepted, because the unit loads only confirmed tables and a restart removes none.
    Neither drop-in has a `[Unit]` section.
    `nftables.service` comes before the network, so an order after a mount can make systemd drop its start, and the target then boots without the operator's rules.
    The unit sets `TimeoutStartSec=420`, which covers the 5 minutes that `load-tables` waits for the lock.
    The drop-in sets 600 seconds, which systemd counts for each command.
    In `seawall.conf`, `timeout` ends `load-tables` after at most 335 seconds at a start or a reload, and `systemctl` after 20.
    So neither uses up the start timeout, and a load that hangs leads to the restart of the unit.
    In `00-seawall.conf`, `timeout` ends the helper after at most 125 seconds, so the stock command keeps 7 minutes.
    `nftables.service` is a oneshot unit, which has no start timeout by default, so the 600 seconds also end a stock command that hangs.
    The commands of a stop have the stop timeout of systemd, 90 seconds by default, so that a held lock does not delay a shutdown for longer.
    `timeout` ends the helper of the stop command after at most 35 seconds, and `load-tables` after at most 45.
    So a held lock does not end a stop as `failed`, and the boot unit goes on waiting for the lock.
    With a stop timeout of the operator under 65 seconds, the service can still end `failed`.
    `load-ruleset` waits at most 10 seconds for the lock, because the operator's rules are missing while a start waits.
    A run whose wait for the lock ends loads no table.
    The restarted unit then runs its own load, with a wait of its own.
    After a reload of `nftables.service`, the active unit also runs its own load when the one of the drop-in succeeded (`ReloadPropagatedFrom=`).
    systemd merges this reload of the unit with a restart that the drop-in asked for.
    When the load of the unit fails too, no table is loaded until the next restart of the unit, the next start, reload or stop of `nftables.service`, or the next reboot.
*   **The file.** It starts with `table inet <table>` and `delete table inet <table>`, then holds the rules that `apply` loaded.
    So `nft -f` on the file itself replaces the table in one transaction, and the helper changes the second line as "Loads in place" says.
    "The helper" in [seawall.md](seawall.md) gives who writes and removes it, in which order, and how the mark tells a file of a `confirm` that failed from the file of a confirmed plan.
*   **Both parts are required.** `apply` and `confirm` of a firewall step check that the unit is enabled and that systemd has loaded the drop-in `seawall.conf` (`systemctl show -p DropInPaths`).
    They ask systemd, because a drop-in file that systemd has not loaded protects nothing.
    A file that somebody deletes stays in the list until the next `daemon-reload` or reboot, so the check does not see that loss before.
*   **Beside ufw and firewalld.** The tables stay through a reload, a restart and a stop of either one.
    On Debian 12, Ubuntu 22.04 and Ubuntu 24.04, a start of `firewalld.service` stops a running `nftables.service`, and the drop-in loads the tables again.

A `flush ruleset` by hand removes the tables until the next load.
The check `firewall-seawall-tables-loaded` reads `seawall_tables`, is a finding while a file's table is missing, and has `retest = "always"`.
So it covers a confirmed `firewall_restrict_port` step, which has a file.
A step that no `confirm` reached has no file, so the check does not see its table, and a reboot removes that table for good.
A `confirm` that was cut off can leave a file.
`load-tables` leaves its table out at the next boot, unless that `confirm` had passed every check, and the check is then a finding.
A table whose reverse failed to remove the file is a finding too.
A restart of the unit then loads the reversed rule, so the advice of the check gives the signs that tell the two cases apart.
A table with no mark is a finding that no restart clears, so the advice names that case before the restart.
A loaded table is a finding too when the ruleset is over the work limit of the helper or its text is not clear ("Firewall values").
So the advice starts with `nft list table inet seawall-<plan id>`, and a table that shows rules and no `flags dormant` needs no restart and no reverse.

### Health types

The base design's `ssh_reconnect` runs after every step, first.
It tests the SSH login of `seawall-read`, PAM's account and session stacks for it, and the front of the way in, which answers the helper's checksum itself.
So it covers the tool's own path through what `sshd_set` and `config_set` change.
It does not test `sudo` or a socket, because no call of the tool uses `sudo` and this one uses no socket.
Three types compare the target after the step with the target before it:

*   **`ports_unchanged`.** Before the step, the fix flow reads `listening_ports` and opens a TCP connection from the tool's machine to each non-local TCP port.
    After the step, every port that listened still listens, and every port that accepted a connection still accepts one.
    A port that listened on a non-local address must still do so.
    A port that listened only on a local address can listen on either.
    A change of the port's unit or of the firewall answer in `listening_ports` is no loss.
    The check fails with `port_lost` and the first lost port in the order of the fact, such as `tcp/5432`.
    *   The connections go to at most 64 ports, the lowest first, 8 at a time, 10 seconds each.
        Each closes at once, with nothing sent.
        A connection that opens counts as accepted.
        The record gives the number of ports over the 64, which are still compared by `listening_ports`.
    *   The port of the scope file and the TCP ports of the SSH units of the plan's family, `ssh.service` and `ssh.socket` on Debian and Ubuntu, get no connection.
        `ssh_reconnect` tests the login there, and `ufw limit` counts the connections to that port.
        Behind a port forward, the two can differ.
        When no TCP port has one of the two units, one of the ports with the unit `-` or `init.scope` can be the SSH port, so none of them gets a connection.
        `listening_ports` still compares them.
    *   The plan's expected closed ports are left out, for TCP and UDP.
*   **`units_unchanged`.** Before the step, the fix flow reads `active_units`, and it reads them again after the step.
    The check compares the services that were `active`, `reloading` or `refreshing` before the step.
    It fails with `unit_lost` and the first lost service in the order of the names.
    A service is lost in one of these cases:
    *   It is `failed` now.
    *   Its sub-state is `auto-restart` or `auto-restart-queued`.
    *   Its `NRestarts` is over 0 now and differs from the value before the step.
        systemd raises the count at each automatic restart, and a start by hand sets it to 0.
        So the check sees an automatic restart also after a start by hand, and a start by hand alone is no loss.
        After a start by hand, automatic restarts can bring the count back to exactly the old value.
        The check does not see those.
    *   It is `activating` now.
        It ran before the step, so it started again, and that start did not end before the read.
        A service with a slow start can fail the check this way.
    *   It is gone and has a long-running type: `simple`, `exec`, `forking`, `notify`, `dbus` or `notify-reload`.

    Services of type `oneshot` are left out, so `apt-daily`, `man-db`, `logrotate` and `fstrim` cannot fail the check by ending.
    A job that ends by itself but has a long-running type can fail it.
    The plan's expected stopped units are left out.
*   **`fact_value`.** After the step, the fix flow reads one fact through the helper and compares the value with the ones that the step sets.
    It fails with `value_differs` and the value that was read.
    For `service_enable`, the values are the clean values of the check for the entry: `enabled active` for `auditd`, `aide-timer` and `cron`, and also `static active` for `rsyslog`.
    For `logrotate-timer` and `systemd-timesyncd`, the unit is `active` with any unit file state.
    For each other step type, the value must be the one from before the step, or `active` with the same unit file state.
    So a step whose restart starts a stopped or failed unit passes.

Some ports and services end in normal use, and a fix must not be reversed for them.
`ports_unchanged` and `units_unchanged` leave out this closed list, in `crates/gateway/src/unchanged.rs`:

| Left out | Why |
| --- | --- |
| The service `user@<uid>.service`, and the ports of such a service or of a `session-<id>.scope` | It ends when the person logs out |
| A service that a socket with `Accept=yes` started for one IPv4 or IPv6 connection, and its ports. Its instance name is `<n>-<address>:<port>-<address>:<port>`, with the socket's cookie after `<n>` in newer versions of systemd | It ends with its connection, which can be the gateway's own. The name for an `AF_UNIX` socket, `<n>-<pid>-<uid>`, is only numbers, so such a service is compared |
| Seawall's own undo services, `seawall-reverse-<plan id>.service`, `seawall-undo-ssh@<plan id>.service` and `seawall-undo-firewall@<plan id>.service`, in every state. Only `units_unchanged` leaves them out | Such a service ends when the undo of another plan ends. One server can have a plan under another name of the scope file, or from another gateway. The result of that undo says nothing about this step. What the undo changes in other services is still compared, and `active_units` still lists the undo service while it runs. systemd unloads it when it ends, also when it failed |
| `systemd-hostnamed.service`, `systemd-localed.service`, `systemd-timedated.service`, `systemd-machined.service`, `packagekit.service` and `fwupd.service`, when the service is only gone | They stop by themselves when nothing uses them. A failure or a restart still counts |
| A UDP port from 32768 to 60999, except 51820 | It can be the socket of a client, such as a DNS query. Port 51820 is the usual port of WireGuard, whose socket the kernel owns. The unit does not tell such a socket from another one, so the port is compared for every unit, also for one of the first two rows |

Four limits follow from this list:

*   A TCP port that a service opens for one transfer, such as a passive FTP data port, is compared.
    When it closes, the check fails and the step is reversed.
*   The UDP range is the default of Linux, and no fact gives the range of the target.
    On a target with another `net.ipv4.ip_local_port_range`, the socket of a client outside the default range can fail the check, and the step is reversed.
*   A WireGuard port from 32768 to 60999 other than 51820 is not compared, so its loss is not seen.
*   A client socket that gets port 51820 by chance counts as a lost port when it ends, and the step is reversed.

**When the reads run.** A plan can wait for days, so `fix_plan` reads no state for these checks.
`fix_approve` reads it after its other refusals, immediately before the plan starts: one batch with every fact of the plan's checks, which ends within 30 seconds, then the connections to the ports.
A fact that cannot be read refuses the approval with `read_failed`.
Nothing has gone to the executor then, and the plan stays pending.
A plan whose checks compare nothing reads nothing there.

After the step, the first of these checks that runs waits 10 seconds, so that a service that dies soon after the step is seen.
Then one batch reads every fact again, and the other checks use the same values.
So the state after the step costs one SSH connection.
A read that failed fails only the check that needs it, with `timeout` for a batch that reached its deadline, and else with the reason of the read.
The name of the fact is then the item of the failure.
A service that fails later than these reads is not seen.

| Health type | Status |
| --- | --- |
| `ssh_reconnect`, `tcp_connect`, `ports_unchanged`, `units_unchanged`, `fact_value` | built |

The health types of each step type are fixed in `crates/protocol`, also for a step type that the helper does not perform yet.
A check cannot name, add or remove them.
The plan stores the state from before the step, and the outcome line the state after it.
The record holds a value over 16 KiB as its first 16 KiB, its size and its SHA-256.
So the `detail` of `port_lost` and `unit_lost` holds the line of the port or service from before the step and the one from after it, or `none`.

| Step type | Health types |
| --- | --- |
| `ssh_disable_password_login`, `account_lock`, `sshd_set`, `sudo_default_set`, `account_lock_empty`, `account_nologin` | `ssh_reconnect` |
| `sysctl_set`, `service_disable` | `ssh_reconnect`, `ports_unchanged`, `units_unchanged` |
| `config_set` | `ssh_reconnect`, `units_unchanged`, and `fact_value` of the unit that the after-action restarts or signals |
| `file_restrict`, `glob_restrict`, `logfile_restrict`, `kmod_disable`, `mount_option_add` | `ssh_reconnect`, `units_unchanged` |
| `service_enable` | `ssh_reconnect`, `fact_value` of the unit |
| `audit_rules_add` | `ssh_reconnect`, `fact_value` of `unit auditd.service` |
| `firewall_restrict_port` | `ssh_reconnect`, `tcp_connect` (as in the base design) |
| `firewall_default_drop` | `ssh_reconnect`, `ports_unchanged` |

### Watch period

A failure can show later than the health window: a crash-looping unit that restarts after a minute, a module that a service loads at its next start, a firewall rule that stops a protocol used once an hour.
An approver can add a watch period to a fix.

*   `fix_approve` takes `watch_hours`, 0 to 72, default `watch_hours_default` of the configuration file (default 0).
    The command line's `--watch <hours>` sets it.
*   After `confirm`, the gateway re-runs the step's health types against the plan's "before" reads every 15 minutes until the period ends.
    It reads the facts in one batch per run.
*   When one fails, the gateway reverses the fix through the base design's `fix_reverse` path, as the approver chose by setting a watch, and writes an `outcome` line with state `watch_failed`, the health type and its reason.
    When the period ends with every run passing, it writes an `outcome` line with state `watch_passed`.
*   A watch survives a gateway restart: the gateway rebuilds the open watches from the record at start.
*   The fix card names the failures that a watch cannot see, such as `noexec` on `/tmp` breaking a package's install script at the next upgrade weeks later.

### Check format

`crates/checks` has this format and its library API: `format.rs` loads an area file, `compare.rs` holds the comparisons, and `library.rs` the checks, their evaluation, their plans and `counts_as_accepted`.
`build.rs` embeds each area file of `checks-library/` and each mapping file of `checks-library/mapping/`.
`mapping.rs` holds the form of a mapping file, which [check_library_profiles.md](check_library_profiles.md) defines.
`outside.rs` loads the second kind of check file, the outside check files of `checks-library/outside/`, whose format is in "Outside checks" of [domain_assessment.md](domain_assessment.md).
The area-file format of this section does not change with it.
The gateway loads `Library::built_in()` at start, evaluates each check with `Check::evaluate` and builds each plan with `Check::plan`.
A run of `check` marks a required check outside the target's profile with the profile `requirement`.
The loader takes the keys `refs` and `refs_reason` of a check.
It refuses the step types and table keys that "Staging" names as refused.
`evaluators.rs` holds the closed list of the key `evaluator`, and `advisory_checks.rs` the three evaluators of [check_library_advisories.md](check_library_advisories.md).
No shipped check uses an evaluator yet.
`src/tables.rs` holds the lists that a check repeats in its area file, `MANAGEMENT_PORTS` and `expected_listeners`, which gives the units of a family, and its tests hold the area files equal to them.
A test there also fails when a check reads a unit that has no row in `crates/protocol/src/names.rs`.
It also holds `SUPPORTED_RELEASES`, the ends of support that the comparison `support_ended` reads, and a test holds each release that a check lists to a row of it.
Its function `range_release` names the release of the range that stands in for another one.
The example below shows the form only.

A check is a `[[check]]` entry of an area file.
The area file's `[defaults]` table gives keys that each check inherits unless it sets them.
The loader checks each key of `[defaults]` on its own, before the first check and also in a file with no check, and the error names `[defaults]` in the place of the check id.
`crates/checks` refuses an unknown key at any level, as in the base design.

```toml
[defaults]
area = "sysctl"
distributions = ["debian 13", "ubuntu 24.04", "debian 12", "ubuntu 22.04"]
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

*   `id` matches `^[a-z0-9][a-z0-9-]{0,63}$` and is unique across the library.
    An id never changes and is never reused, because the record names it.
*   `title` is 1 to 100 characters, in Seawall's own words.
*   `area` is the area file's name without `.toml`, one of the 17 of "The areas".
*   `class` is `reversible` or `human-only`.
*   `exposure` is `initial-access`, `privilege-escalation`, `detection` (logging and audit) or `hardening`.
*   `distributions` lists values of `os_release`, such as `debian 13`, or patterns: `debian *` matches every release of `debian`.
    The loader refuses a pattern unless every read of the check is `os_release`, because an expected value of any other fact holds only for the releases it was tested on.
    It also refuses `*` alone, a part of a version such as `debian 1*`, and a pattern beside an exact release of the same id.
    A release of RHEL, Rocky Linux or AlmaLinux has the major number only, such as `rocky 9`.
    The loader refuses `rocky 9.9`, in a draft too, because no target matches it.
    `profiles` lists `baseline`, `strict` or both, and always holds `strict` ("Profiles").
*   `read` lists 1 to 8 reads.
    Each has `fact`, `argument` when the fact takes one (two words for `config_value`, written `"journald Storage"`), `finding_when` with one comparison, and `unset_is` (`finding` or `clean`), required when the fact can print one of its unset words.
    These are `unset` for `config_value` and `limits`, `absent` and `none` for `pam_stack`, and `unset`, `absent`, `none` and `not-found` for every other fact.
    So `none` is a plain value of `config_value`, such as `Storage=none` of `coredump`.
    A read can also have `finding_when_by_distribution`, a table from distribution to comparison.
    Its keys are exact releases that the check lists, never patterns, and the rule on the major number holds for them too.
    A read of `scan` needs `scan_class`, one of the classes of "The scan", and no other fact takes this key.
    The comparison then reads only the lines of that class, and field 1 is the first field after the class word.
    A read of `scan` has no `argument`, because the excluded paths belong to a target, and a check has at most one such read.
    `unset_is_by_distribution` is such a table too, from distribution to `finding` or `clean`, and beats `unset_is` on the releases that it names.
    Its keys follow the same rules.
    It serves `logging-forward-to-syslog`, because the built-in default of journald differs between releases.
    A read of `config_value` for `faillock` or `pwquality` can have `module_line`, a service of `pam_stack` such as `"common-auth"`.
    An argument on the line of a PAM module beats the file of the module, so the check then reads the stack too and gives each line of `pam_faillock.so` or `pam_pwquality.so` its own value.
    That value is the last argument of the key on that line that the helper prints and the module takes, or without one the value of the file.
    For `pam_faillock.so`, the helper prints the number that the module reads, so `fail_interval=60s` counts as 60 and `unlock_time=never` as 0.
    For `pam_pwquality.so`, it prints only a plain number.
    It prints any other value as `<blanked>`.
    The check does not see such a value, and an earlier argument of the same key on that line counts, or the value of the file.
    `pam_faillock.so` ignores a time above 604800 seconds, so such an argument is skipped.
    A negative number, a `deny` above 65535 and a time above 4294967295 turn into another number in that module, so they give `unexpected_value`.
    The read is a finding when one line is, and its item has the argument, such as `deny=100`, as its field.
    A stack with no line of the module leaves the value of the file.
    A failed read of the stack is never `clean`.
    The key must be an argument of `PAM_ARGUMENTS`, because the helper prints no other, so `dictcheck`, `enforcing`, `maxrepeat` and `maxsequence` cannot have it.
*   `combine` is `any` (a finding when any read is a finding, the default), `all` or `first-and-any`.
    `first-and-any` is a finding when the first read and at least one other read are findings, and needs two or more reads.
    It serves `pam-pwquality-classes`: `minclass` is below 4, and one of the four credits does not ask for its class.
    It also serves `ssh-x11-forwarding-off`: `X11Forwarding` is not `no`, and one of these holds: `DisableForwarding` is not `yes`, the `openssh-server` package is not known to apply it to X11, or a `Match` block sets `DisableForwarding` again.
    It also serves `audit-max-log-file-action`: `max_log_file_action` is not `keep_logs`, and it is not `rotate` either or `num_logs` is below 2.
    It also serves `audit-space-left-action`: the action is not `exec`, `single` or `halt`, and it is not `email` either or no mail program is there.
    `all` serves checks such as `time-daemon-active`, which reads `unit chrony.service` and `unit systemd-timesyncd.service`.
*   `retest` is `findings` (the default: the re-test timer re-runs the check when it has a closed finding, or an open one that only a person can fix, as "Re-test" in [seawall.md](seawall.md) says) or `always` (the re-test timer runs it on every target each time).
    `always` serves checks whose state can change without a fix: `boot-os-supported`, `firewall-seawall-tables-loaded`, `kernel-reboot-pending`, `package-below-fixed` and the advisory data checks.
*   `requires` lists check ids.
    The loader refuses a cycle.
    It refuses a check that has more than 12 reads together with all its requirements, direct and indirect, because `fix_plan` reads them all for one check.
    The stack of a `module_line` counts as one of them.
    It also refuses a required check that does not run on each distribution of this check, a pattern included, because the required check has no line on such a distribution and this check can never run there.
    When a required check is not `clean` on the target, this check is `not_checked` with `requirement_not_met` and the id, and counts as its requirement counts ("Exit codes").
    A required check outside the target's profile is still read for the requirement, and writes its line with the profile marked `requirement`.
    The audit rule checks require `audit-active`.
*   `fix` has `step`, which can be a staged step type, and its table key (`setting`, `path`, `glob`, `unit`, `module`, `ruleset`, `mount` and `option`).
    `sshd_set` takes `setting`, an entry of `sshd_settings` whose keyword is the argument of an `sshd_option` read of the check.
    `config_set` takes `setting` too, an entry of `config_settings` such as `"login_defs PASS_MAX_DAYS-365"`: the file id and the key are the argument of a `config_value` read of the check.
    For an entry of the file id `limits`, such as `"limits core-0"`, the key is the argument of a `limits` read instead.
    `sudo_default_set` takes `setting`, an entry of `sudo_settings`, and the check must read `sudo_defaults`.
    `sysctl_set` takes `setting`, an entry of `sysctl_settings` whose key is the argument of a `sysctl` read of the check.
    `kmod_disable` takes `module`, an entry of `modules` that is the argument of a `kmod` read of the check.
    `audit_rules_add` takes `ruleset`, an entry of `audit_rulesets` that is the argument of an `audit_ruleset` read of the check.
    `account_lock_empty` and `account_nologin` take no key, and the check must read `accounts`.
    `service_disable` takes `unit`, an entry of `units_disable`, and the check must read the fact `unit`.
    `service_enable` takes `unit`, an entry of `units_enable`, and the check must read the unit that the entry stands for.
    That unit is `dailyaidecheck.timer` for `aide-timer`, `logrotate.timer` for `logrotate-timer`, and `<entry>.service` for each other entry.
    `file_restrict` takes `path`, an entry of `paths`, and `glob_restrict` takes `glob`, an entry of `globs`.
    That entry is the argument of a `file_meta` or `glob_meta` read of the check.
    `firewall_restrict_port` takes `allowed`, its allowed addresses in the helper's comma-separated form, and the other two step types of the base design take no key.
    The fix's step type must change a fact that the check reads.
    With `account_lock`, the loader refuses `finding` in `unset_is` and `unset_is_by_distribution` of a read of `account_state`, because the step cannot lock an absent account.
    For a gated step, the argument is the account name or path of the finding's result.
    For `firewall_default_drop`, the ports come from `listening_ports` at plan time, and the fix card shows them.
    `Check::plan` derives the plan's expected closed ports and stopped units per step type: `service_disable`, the entry's units and the ports that `listening_ports` gives those units.
    `firewall_restrict_port`, the port.
    `firewall_default_drop`, every non-local listening TCP port missing from the list.
    Every other step type, none.
*   `advice` is 1 to 600 characters in Seawall's own words: what a person does about a human-only finding, or what can break for a reversible one.
*   `evaluator` replaces `read` for a check whose logic is code in `crates/checks`.
    Its closed list has `advisories_below_fixed`, `ubuntu_pro_only` and `kernel_reboot_pending`, which [check_library_advisories.md](check_library_advisories.md) defines.
    The loader refuses an unknown name, and `evaluator` beside `read` or beside a `combine` of the check itself.
    A `combine` of `[defaults]` has no effect on such a check.
    A check with neither `read` nor `evaluator` is refused too, and so is a pattern such as `debian *` with an evaluator.
*   `refs` and `refs_reason` say why no benchmark mapping lists the check.
    "Mapping files" of [check_library_profiles.md](check_library_profiles.md) defines them.
    `[defaults]` refuses both.
*   `problem`, `means`, `why` and the optional `problem_one` are the explanation of the check, for a person without security knowledge.
    `problem` names the problem in at most 60 characters.
    `means` says what is true on the server, in at most 300 characters.
    `why` says what somebody can do because of it, in at most 300 characters.
    `problem_one` names the problem of a single item in at most 60 characters, with `{item}` once in the place of its name.
    `{item}` counts as six characters.
    Each text is one line with no blank at either end, and has no other brace.
    A check has the first three together, or none of the four keys.
    `[defaults]` refuses all four, because each check has its own.

`checks-library/explanation-missing.txt` lists the built-in checks that have no explanation yet, one id per line, in order.
`Library::built_in()` refuses the library when a check has neither an explanation nor a line in the list.
It also refuses a line whose check has an explanation or does not exist.
`Library::parse_area` accepts a check without an explanation, because a draft has none.
The list can only get shorter: `tests/explanation_tests.rs` refuses an id that a frozen copy of the first list does not have.
The same tests hold every built-in explanation to the wording rules, which "Explain a check" of [CONTRIBUTING.md](../../CONTRIBUTING.md) gives.
No test can tell whether a text says more than its check reads, so each text has a review too.
The page of `seawall web` shows the explanations.

The comparisons are a general closed list.
Facts arrive normalised, so no comparison parses a file:

| Comparison | A finding when |
| --- | --- |
| `equals`, `not_equals`, `in`, `not_in` | The value is, or is not, the given value or one of the list |
| `int_below`, `int_above` | The value is a whole number below or above the bound. `unlimited` is above every bound. Another value is `check_failed` with `unexpected_value` |
| `mode_exceeds` | The mode field has a bit outside the given mode |
| `owner_not`, `group_not_in` | The owner or group field differs |
| `word_missing`, `word_present` | The word is missing from, or present in, the value split on blanks and commas |
| `word_int_above` | Arguments of a PAM rule only, as a field comparison: the last word `<name>=<number>` of the field has a number above the bound, for example `{ delay = 3999999 }`. The name is a number argument of `PAM_ARGUMENTS`, and the bound is -1 or more. A field without the word does not match. A number that cannot be read is `check_failed` with `unexpected_value` |
| `base_name` | The module of a PAM rule only, as a field comparison: the part after the last `/` is the given name, which ends in `.so`. A rule can name its module by path, such as `/usr/lib/x86_64-linux-gnu/security/pam_unix.so` |
| `list_has_any` | The value split on commas and line feeds holds any given word. As a field comparison, it reads the arguments of a PAM rule, and each word is a flag of `PAM_ARGUMENTS` |
| `has_line`, `lacks_line` | A line equals, or no line equals, the given text |
| `any_line`, `no_line` | Any line, or no line, matches every field comparison of the table, by field number. A field comparison is one of the comparisons above, or a list of one or more of them that must all match. The item of `any_line` is field 1 of the line. For `pam_stack` it is the service, with all matching rules as its fields. For `file_meta` it is the path id of the read. For `package_versions` it is `<name>:<architecture>`, because a package can be installed for several architectures. For `sudo_rules`, `apt_sources` and `apt_sources_unsigned` it is the whole line, because many rules share the file in field 1, and many sources the type. A false one settles the line, also when another cannot read its field, such as `int_above` on `unset`. A line without a field of the table is `unexpected_value`. A value of exactly `none` has no line |
| `not_empty` | The fact printed a line other than `none` |
| `duplicate_field` | Two lines share the value of the given field. A value of exactly `none` has no line |
| `support_ended` | `os_release` only, written `support_ended = true`: the security support of the release has ended on the day of the check, by the table `supported_releases` |
| `version_below` | Packages only: the installed version is below the given Debian version. The base design's `package-below-fixed` keeps it with its written fixed versions until [check_library_advisories.md](check_library_advisories.md) replaces that check's `read` with `evaluator = "advisories_below_fixed"`, so no comparison reads advisory data |

That makes 22 comparisons.

`support_ended` compares the day of the check with the table `supported_releases` of [check_library_catalogue.md](check_library_catalogue.md):

*   The table gives the end date of the support of each release, from the publisher's own page or package, and each extended support programme with its end.
    The state is `clean` before that date, and `finding` from that date on.
*   For Debian, the free support ends with LTS.
    A separate group does that work, and it covers fewer architectures and packages.
    For Ubuntu, it ends with standard security maintenance.
    Ubuntu Pro is not free support here, because a server gets it only after a person attaches the server to a subscription, and the tool cannot see that.
    For Rocky Linux and AlmaLinux, it ends with the security support of the major release.
*   For RHEL, the date is the end of the maintenance support.
    Its updates need a subscription, so the finding does not call the support free.
*   For these three, the comparison takes the major release of the value, so it does not find a minor release that gets no more updates.
*   The item of a finding has the key `os_release`.
    Its fields are the release, `free security support ended <date>`, or `maintenance support ended <date>` for RHEL, then `<programme> until <date>` or `<programme> ended <date>` for each programme, or `no extended support`.
*   A Debian or Ubuntu release that is not in the table is `check_failed` with `release_unknown`.
*   The day is the UTC day of the tool's machine.
    The gateway passes it to the evaluation as text, so a test sets any day.
    A day before the one on which the table was read is `check_failed` with `clock_too_early`.
    A clock that is wrong but later cannot be detected, and it gives a wrong state.
    The `time` of the record line comes from the same clock.

The comparison must fit the value form of its fact, which `crates/protocol` gives.
The loader refuses, for example, `mode_exceeds` on `sshd_option`.
It also refuses `not_empty` on `sshd_option`, because that comparison finds the value `unset`.
A read of `scan` takes only `not_empty` and `any_line`, on the lines of its class, because a scan that is cut can prove a line and never that there is none.
`any_line` and `no_line` fit the facts whose lines have fields, which `ValueForm::fields()` of `crates/protocol` gives.
`duplicate_field` fits `accounts` and `groups`, whose lines can share a value.
Each field number must exist, and each field comparison must fit its field.
`equals`, `not_equals`, `in` and `not_in` need values that the field can have.
The control of a `pam_stack` rule is `required`, `requisite`, `sufficient`, `optional` or a list in brackets as the fact prints it, such as `[success=1,default=ignore]`.
In a field comparison, the module of a `pam_stack` rule ends in `.so`.
When a table names settings of `sudo_defaults` in field 1 with `equals` or `in`, each value or bound for field 2 must be one that at least one of these settings can have.
So `15` fits `timestamp_timeout` and not `use_pty`.
`int_below` and `int_above` need a field of whole numbers and a bound that has a value of the field on each side.
`mode_exceeds` needs a mode, and `owner_not` and `group_not_in` the name of an owner or a group.
`owner_not` and `group_not_in` fit a field only, never a whole value.
The arguments of a `pam_stack` rule and the tags of a `sudo_rules` line also take `word_missing` and `word_present`, and a word for the tags must be a tag, such as `NOPASSWD`.
For the restart count of `active_units`, from 0 to 4294967295, `int_below` takes 1 to 4294967295 and `int_above` 0 to 4294967294.
So a misspelled state, such as `actve`, or a bound such as `int_below = 0` is refused at load and cannot make a check always clean.
On `sshd_match_keywords`, whose lines have one field, they take only the field number 1 with `equals`, `not_equals`, `in` or `not_in`.
The text of `has_line` and `lacks_line` is one line that the fact can print.
They do not fit `shell_settings`, whose value is always three lines.
A word of `list_has_any` is not empty and has no comma, no line feed and no blank at either end.

A finding of `any_line` has one item per matching line, with the fields of the line.
The item's key is field 1 of the line, such as the service of `active_units`.
For `unit`, whose field 1 is the unit file state, the key is the argument of the read, the unit.
For `file_meta`, whose field 1 is the file type, it is the argument of the read too, such as `passwd`.
For `glob_meta` and `sshd_host_keys`, field 1 is the path of the file.
For `package_versions`, the key is `<name>:<architecture>`, such as `libc6:amd64`, because a package can be installed for several architectures.
For `sudo_rules`, `apt_sources` and `apt_sources_unsigned`, the key is the whole line, because many rules share the file in field 1, and many sources the type.
Equal lines of the two facts on package sources are one item.
For `listening_ports`, whose field 1 is only the protocol, the key is `<protocol>/<port>`.
For `scan`, the key is the path, the last field of the line, and the other fields are those of the item.
This holds for `not_empty` too.
A finding of `duplicate_field` has one item per shared value, with that value as its key and field 1 of each of its lines as its fields.
`fix_plan` takes the key as its argument ([seawall.md](seawall.md)).

### Profiles

Two profiles come with the library.
`Library::profile` of `crates/checks` gives the checks of each.
A name that is not a profile of the library is refused with `profile_unknown` by `check`, and by `scope_check` for that target.

*   **Membership.** A check is in `strict` always.
    It is in `baseline` when its fix, or for a human-only check the change its advice asks, cannot stop a service that the server runs on purpose.
    A check whose advice names a server role that needs the opposite setting (a router, a container host, a server that mounts removable media or runs snaps) is `strict` only.
    Each check's `profiles` key states the result, and the review of each area file checks it against this rule.
*   **Choice.** The scope file's `profile` key per target, default `baseline`.
    `seawall check --profile <name>` overrides it for one run.
    Each `check` line records the profile.
    The range's scope files set `strict`.
*   **Custom profiles** are in [check_library_profiles.md](check_library_profiles.md).
    `parse_profile` of `crates/checks` checks the name and the text of one, and `Library::resolve` gives its checks.

### The areas

For each area: the number of checks, the facts, the reversible steps, the human-only checks and why.
"Overview" of [check_library_catalogue.md](check_library_catalogue.md) names the checks that are in the area files.

| Area | Checks | Facts | Reversible steps | Human-only, and why |
| --- | --- | --- | --- | --- |
| `ssh` | 34 | `sshd_option`, `sshd_host_keys`, `sshd_match_keywords`, `file_meta`, `glob_meta`, `config_value`, `ssh_password_login`, `package_version` | `sshd_set`, `ssh_disable_password_login`, `file_restrict`, `glob_restrict` | `AllowUsers` and `AllowGroups`: the people are the site's, and a wrong list locks out its administrators. A setting that a `Match` block overrides: the steps write global drop-ins only |
| `sudo` | 10 | `sudo_defaults`, `sudo_rules`, `file_meta`, `glob_meta`, `pam_stack`, `groups`, `package_version` | `sudo_default_set` (`use_pty`, `logfile`, `timestamp_timeout`) | `NOPASSWD` rules, `!authenticate` and `exempt_group` settings: removing one can break automation the tool cannot see. Who can use `su`: the site's choice |
| `accounts` | 32 | `accounts`, `groups`, `shells`, `root_path`, `shell_settings`, `config_value`, `account_state` | `config_set` (`PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE`, `ENCRYPT_METHOD`, `UMASK`, `INACTIVE`), `account_lock`, `account_lock_empty`, `account_nologin` | Aging of existing accounts: a maximum age on an old password expires it at once. UID 0 other than root, duplicate UIDs, GIDs and names, members of `shadow`: a person decides which account is wrong. The root password |
| `pam` | 21 | `pam_stack`, `config_value` | `config_set` of `pwquality` (drop-in) and `faillock` (line) | Adding or removing a PAM module, or removing `nullok`: PAM governs every login path, the console included, and `ssh_reconnect` tests only the tool's key login. Debian's `pam-auth-update` also rewrites the files. The `config_set` checks require the module check |
| `sysctl` | 36 | `sysctl`, `sysctl_persisted` | `sysctl_set` | `kernel.kexec_load_disabled`: only a reboot clears it, so no reverse exists |
| `kmod` | 15 | `kmod` | `kmod_disable` | A module in use: unloading it breaks its user. The finding stays, and the advice says so. `squashfs` while `snapd` runs |
| `files` | 32 | `file_meta`, `glob_meta`, `scan` (class `log_file`) | `file_restrict`, `glob_restrict`, `logfile_restrict` | None among the listed paths. A log file that `logrotate` recreates wide returns, and the advice names its `create` line |
| `scans` | 5 | `scan` | None | A setuid file that no package owns or that differs from its package is a sign of compromise or a local install: a person investigates, and a change destroys evidence. World-writable files, folders without the sticky bit and files without an owner belong to the site's users |
| `services` | 36 | `unit`, `package_version`, `active_units`, `listening_ports` | `service_disable` | Removing the package, which the benchmarks ask: a non-goal. `service_disable` stops and masks instead, and the advice names the package |
| `time` | 7 | `time_sync`, `unit`, `config_value` | `service_enable`, `service_disable` of a second daemon | The time servers: they are the site's |
| `logging` | 10 | `config_value`, `unit` | `config_set` of `journald` (`Storage`, `Compress`, `ForwardToSyslog`), `service_enable` of `rsyslog` and `logrotate-timer`, `service_disable` of `journal-remote` | The remote log host: the site's |
| `audit` | 36 | `audit_status`, `audit_ruleset`, `audit_ruleset_persisted`, `config_value`, `file_meta`, `glob_meta`, `kernel_cmdline`, `package_version`, `unit` | `audit_rules_add`, `config_set` of `auditd` (`max_log_file`, `max_log_file_action`), `service_enable` | Installing `auditd`: a package change. Immutable rules: only a reboot reverses them. Rules for privileged commands: per target, from its setuid files. Actions that halt the system or mail an administrator: an availability decision and the site's mail. `audit=1` and `audit_backlog_limit` at boot: they need a reboot |
| `cron` | 11 | `file_meta`, `glob_meta`, `unit`, `package_version` | `file_restrict`, `glob_restrict`, `service_enable` of `cron` | `cron.allow` and `at.allow`: the people are the site's. A user who is not listed can no longer change their cron jobs or schedule an `at` job |
| `mounts` | 26 | `mount`, `mount_persisted` | `mount_option_add`, if A2 holds | A separate partition for `/tmp`, `/var`, `/var/tmp`, `/var/log`, `/var/log/audit` or `/home`: no reverse. The helper does not perform `mount_option_add` yet, so the option checks are human-only too |
| `firewall` | 8 | `firewall_input`, `listening_ports`, `listening`, `seawall_tables` | `firewall_default_drop`, `firewall_restrict_port` | A target with ufw or firewalld active: advice in that tool's terms |
| `boot` | 18 | `os_release`, `file_meta`, `grub_password`, `kernel_cmdline`, `banner`, `apparmor`, `limits`, `config_value`, `package_version`, `sysctl`, `apt_setting`, `apt_sources_unsigned` | `file_restrict` of `grub.cfg`, `config_set` of `coredump` and a `limits.d` drop-in | The upgrade of a release without security updates: a person's project. The bootloader password: a secret. AppArmor at boot and enforce mode: a reboot, and enforce mode can stop a program. Banner text: the site's legal text. Automatic security updates: they upgrade packages |
| `packages` | 5 | [check_library_advisories.md](check_library_advisories.md) | None | Upgrades are a non-goal |

The counts come from [check_library_catalogue.md](check_library_catalogue.md) and add up to 342: 226 with a reversible fix and 116 advice only.
The catalogue holds the row of each check.

### Keeping checks true to the distribution

1.  **Each check names its distributions.** A check runs only on the `os_release` values it lists, and writes no line elsewhere.
    Only a check that reads nothing but `os_release` can name every release of a distribution, with a pattern.
    Today that is `boot-os-supported`.
    It lists the releases of RHEL, Rocky Linux and AlmaLinux by name, because a pattern also covers release 8, which then gets a `check_failed` line.
    The helper prints the whole `VERSION_ID`, such as `rocky 9.9`, and the record keeps it.
    `release_of` of `crates/protocol/src/release.rs` gives the release that a check lists, `rocky 9`.
    Each reader of the value calls it, and a version of an unexpected form matches no release.
    An expected value that differs between distributions is written in `finding_when_by_distribution`.
    A name that differs between the families of distributions is a row of `crates/protocol/src/names.rs` ("The Rust helper").
    An area file has the names of the Debian family, because every check that reads a unit lists only Debian and Ubuntu releases.
2.  **Default-machine expectations.** The range's `default` machine of each distribution is the pinned cloud image with only the helper and its accounts installed.
    The range test runs every check on it and compares the states with `checks-library/expected/<distribution>.toml`.
    A new image, a new snapshot or a changed check that changes a state fails the `integration` job until the file changes in the same pull request.
3.  **Planted and clean machines.** Each check is planted on the `planted` machine and made clean on the `clean` machine of every distribution it lists.
    A check with a pattern has its plants on the releases of the range: `debian 13`, `debian 12`, `ubuntu 24.04` and `ubuntu 22.04`.
    The range does not run every release of the Red Hat family.
    `rocky 9` stands in for `rhel 9` and `almalinux 9`, and `almalinux 10` for `rhel 10` and `rocky 10`.
    The plant and the expected state of the check are then those of the stand-in, and [checks-library/README.md](../../checks-library/README.md) shows the table to a person.
    So a built-in check that lists a release also lists its stand-in, because a check runs only on the machines of the releases that it lists.
    A test in `src/tables.rs` holds the library to that.
    A draft has no plant, so the rule does not hold for it.
    The machines of the two stand-ins are not built yet, and a list in `crates/checks/tests/plant_tests.rs` names each check that waits for them.
4.  **A weekly drift job.** `.github/workflows/drift.yml` runs once a week and on demand.
    Its job `drift` has `contents: read`.
    It runs `range/up.sh --drift`, which boots the newest daily build of each cloud image with the current distribution archive as the `default` machines only, and `seawall-range-test --case default-expected`.
    A daily build shows a change before a release build has it.
    The case compares every machine before it fails, so a difference on one release does not hide those of the others.
    The case also fails when a check run does not make exactly one call of the helper with its two journal lines, or when the admin channel fails.
    A difference or another failure fails the job, and on `main` the job `issue` then opens or updates one GitHub issue titled "Distribution drift" that names the checks, so a maintainer is notified.
    The job `issue` has `contents: read` and `issues: write`, and runs only `scripts/drift.sh` of its own checkout, so the job that boots downloaded images has no write token.
    The advisory feed workflow has the same two parts ([check_library_advisories.md](check_library_advisories.md), "Testing"), and both share the issue function of `scripts/lib/issue.sh`.
    GitHub disables scheduled workflows after 60 days without repository activity, so `CONTRIBUTING.md` lists the scheduled jobs that are built and how to re-enable them.

A new distribution release is a new value of `os_release`: three range machines, an expectations file, a `distributions` entry on each check that holds for it, advisory data and mapping files.
It also needs a row in the table `supported_releases`.
Debian 12 and Ubuntu 22.04 LTS came this way, except for the mapping files.
Debian 11, Ubuntu 20.04 LTS and Ubuntu 26.04 LTS come this way.
The range does not run the helper on Debian 11 and Ubuntu 20.04.
There it ran in containers, never on the kernel of the release.
On such a release the gate can fail, and the target then shows the state of the gate, never `clean`.

### Changes to the gateway's check flow

The gateway reads `os_release` first on each target and each read of its checks once.
It evaluates a required check before the checks that require it, and a check whose required check is not `clean` is `not_checked` with `requirement_not_met`.
A check of another distribution writes no line.
A target gets the target line when no check of it has a line, or when a check of the request names exact releases and none of those checks lists the target's release.
The target line is one `check` line with state `not_checked`, reason `no_checks_for_distribution` and `{"check":null,"checks":0,"reason":"no_checks_for_distribution","os_release":<value>}`.
It comes before the check lines of the target, so a run that ends between them leaves `not_checked` and never `clean` alone.
So every answer has a fingerprint, and a target on which only `boot-os-supported` ran does not count as clean.
Each `check` line of a target, the target line too, has `checks_without_rule` when checks of the whole library do not run on its release: their number, whatever the profile of the run is.
At 0, and without a known distribution, the key is absent.
The gateway records the number, because a later library can have more rules.
A number computed later then makes an old run look better than it was.
`status` of a run, `report` and the command line show it for each target, and it changes no state and no `exit`.
A target whose `os_release` is not known gets `check_failed` with `no_distribution` on every check.
`fix_plan` then makes no further call to that target, and each read of its checks has the detail "not tried without a distribution".
The batch of a run is sent whole before the distribution is known, so its reads are made.
`fix_plan` reads each fact with its own `inspect` call and writes no run.
A read is complete or failed, and partial only when the helper cuts the entry of its fact.

*   **Runs.** A `check` request writes a `run` line with state `started`, the targets, the profile, host, port and host key of each and a new `corr`, and answers at once with `{"ok":true,"corr":<id>,"targets":[…]}`.
    When the last target is done, the gateway writes a `run` line with state `complete`, or `stopped` after `seawall stop`.
*   **Targets one after the other**, in scope-file order, as the base design defines.
    One SSH connection per target, one `inspect batch` call on it ("Batched reads").
*   **One read per fact and argument**, shared by every check that needs it, written once as a read line.
*   **A deadline per target.** `check_deadline_seconds` (default 900) bounds one target, connection included.
    When it passes, the gateway closes the channel, and every check whose reads did not all arrive is `check_failed` with `deadline`.
    The batch's own deadline (400 seconds with `scan`, 120 without) and the channel timeout (420 seconds with `scan`, 120 without) keep a normal batch well inside it.
    A `check_deadline_seconds` below 420 can end the batch before the scan does.
    The scan is then a read that did not arrive, and the entries before it count.
*   **Evidence rule.** A check is `clean` only when every read it needs arrived complete and, for a check that compares with advisory data, the data is fresh and has an answer for every installed package.
    `kernel-reboot-pending` needs no advisory data.
    Partial evidence can still prove `finding`: a line of a scan class that meets the comparison, one failing read of a multi-read check with `combine = "any"`, or with `first-and-any` the first read and one other read.
    In `crates/checks`, a partial value proves a finding only through `has_line`, `any_line`, `duplicate_field` or `not_empty`, on its lines before the last, since the cut falls in the last line.
    With `module_line`, an argument on such a line of a partial stack also proves a finding of another comparison, such as `int_above`.
    Every other comparison on a partial value gives `check_failed`.
*   **Following a run.** `{"op":"status","corr":<id>}` answers with the run's state, each target's progress and counts per state (`partial` is the progress of a target of an interrupted run with some of its lines missing), and `exit`, the exit code that "Exit codes" gives for the lines so far.
    `"results":true` and `"target":<name>` add the results of that target's check lines, in pages.
    `seawall check` prints the `corr`, asks `status` every 2 seconds, prints each target's counts as it finishes, and exits with the run's `exit` when the run is complete.
    Each request has the base design's per-request timeout, so no long read timeout is needed.
    An interrupted command line leaves the run going, and `seawall status --run <corr>` follows it again.
*   **Results in pages.** A page holds the lines of one target from the index `from` on.
    Its entries take at most 4 MiB, and a longer line is a page of its own.
    The answer gives `next`, the index of the line after the page, or null when the target has no further line now.
    A check has at most 8 entries in `read`, and the stack of a `module_line` is one more read.
    The output of each fact has a limit, so a line is at most 20 MiB.
    An answer to `status` or `fix_plan` is at most 25 MiB: the 12 reads of a check and its requirements, each of 256 KiB and at most 8 times that size in the JSON form, and 1 MiB.
    The size of a page and the size of a line do not depend on the number of checks or targets, and a run ends at the deadline of each target.
    A finding of `scan` stays within the line too: its items hold each printed line of one class once, and `scan` prints at most 4 MiB, which JSON at most doubles.
    So a new check raises no size limit and no time limit.
    `crates/gateway/src/limits.rs` holds the limits, and a test in `crates/gateway/src/check_flow.rs` holds a library of 400 of the largest checks to them.
*   **Current state.** The current state of a target is the set of its lines in its latest complete run with its profile, the `profile` key of the scope file or `baseline`.
    A run of `check --profile` with another profile does not count, so a one-off `baseline` run never hides a finding of a `strict` target.
    A run counts only when the target's host, port and host key in it are those of the scope file, so a new machine under an old name has no complete run.
    `status` without `corr`, `report`, `fix_plan` and the re-test timer read the current state.
    So a profile change takes effect at once: the state is that of the latest complete run of the new profile, and there is none until such a run completes.
    The lines of checks that are not in the profile, those with the profile `requirement`, are in no count and no finding of `report` and of the page.
    `report` gives the lines by area and by exposure, and the findings in the order of their exposure: `initial-access`, `privilege-escalation`, `detection`, `hardening`.
    A gate line, a target line or no complete run stands as `no_checks` with its state and reason.
*   **Re-test.** The base design's re-test timer re-runs the checks behind closed findings and open findings that only a person can fix.
    It also runs every check with `retest = "always"` on every target, in the same pass.
    A re-test is a run with the action `retest`: it has a `corr`, one batch per target, a deadline per target and results in pages.
    It can go beside a run of `check`.
*   **Time and load.** A full `strict` run of one range target without `scan` takes at most 120 seconds and makes one connection to `seawall-check.socket`, as the range case `fix-closes` checks.

### Exit codes

`seawall check` (from the run), `status` and `report` (from the current state) exit 0 when every line counts as accepted, and 1 otherwise.
A line counts as accepted when it is:

*   `clean`;
*   `finding` with an exception that covers every one of its items ([check_library_profiles.md](check_library_profiles.md));
*   `finding` of a required check outside the profile, whose line has the profile `requirement`, because the profile leaves that check out on purpose;
*   `not_checked` with `requirement_not_met`, when the required check itself counts as accepted.

So a check whose requirement is a finding outside the profile counts as accepted, and stays `not_checked`.
Every other line gives 1: any other `finding`, `check_failed` (with any reason, `deadline` included), and `not_checked` with `scan_incomplete` or `helper_too_old`.
A check of another distribution writes no line and does not count.
The rule is one function, `counts_as_accepted(line, target_state, covers)` in `crates/checks`, which the gateway calls at answer time for every answer, with the exceptions active at that moment.
So an exception that expires or is removed makes its finding count again from the next answer, and an exception added after the last run counts at once.
The command line exits with the `exit` value the gateway sends.
A gate line or a target line of a run counts as not accepted, and a `stopped` or `interrupted` run gives 1.
The exit of `report` follows the same rule, and a target with no complete run gives 1.
In `status`, a target with no complete run of `check` gives 1 too, when a run of `check` or `retest` named it.
A target that has left the scope file does not count in `status`, when the command can read that file.

### Approving several plans

*   **Plan request.** `{"op":"fix_plan","target":<name>,"select":{"area":<area>}}`, or `{"check":<id>}`, or `{"all":true}`, next to the base design's form with one finding.
    It makes one plan for each item of each reversible `finding` of the target's current state that matches, leaves out items that an exception covers, and lists the human-only matches and the staged ones with their advice.
    Each plan has its own block.
    No match gives `{"ok":true,"plans":[],"advice":[]}`.
    The command line's form is `seawall fix plan --target <name> (--area <area> | --check <id> | --all)`.
*   **One plan running per target.** The base design's rule "one plan per target at a time" becomes "one plan running per target at a time": approved plans wait, in the order given, and `fix_plan` can make plans while others wait.
*   **Approval.** `fix_approve` takes `plans`, a list of 1 to 64 signed entries of one target.
    A list with plans of two targets is `malformed_request`.
    The gateway checks every signature first and refuses the whole request on the first failure.
    It then writes one `approval` line per plan, answers with a `corr` for the group, and applies the plans one at a time through the base design's fix flow.
    The command line follows the group through `status` as it follows a run.
*   **What stops the group.** A plan whose turn comes after its expiry gets an `outcome` line `not_started` with `plan_expired`, and the group goes on.
    A plan that the helper or the executor refuses without a change (exit 64, or exit 1 such as `busy`) gets the outcome that the base design gives it, and the group goes on when that outcome is `failed`.
    An outcome `unknown` stops the group, also after such a refusal: the block is not used up, so the plan can still change the target.
    A plan that changed the target, or can have changed it, and did not end `applied`: a reversed plan after a failed health check, exit 2, `no_result`, or `plan_in_use` (exit 3, `unknown`: another run can have changed the target), stops the group.
    Each plan after it gets an `outcome` line `not_started` with `run_stopped`, and its approval is withdrawn: a later run needs new signatures.
    `seawall stop` stops the group between two plans in the same way, with reason `stopped`.

### Configuration file

The gateway keeps the base design's `/etc/seawall/config.toml`, its path and its loader's rules (at most 64 KiB, unknown keys refused, `config_invalid` when missing or invalid).
`check`, `retest`, `advisories_import` and `advisories_status` check only `check_deadline_seconds` and `[advisories]`, with the defaults when the file is missing, so a gateway that only checks needs no file.
The loader is in `crates/gateway/src/config.rs`.
It reads the keys whose Status is `built`.
The record folder comes only from the `--record` argument.
Tests pass the file's path as the fix flow tests do.

| Key | Type and range | Default | Required | Status |
| --- | --- | --- | --- | --- |
| `guard_delay_seconds` | Integer, 30 to 3600 | None | Yes | built |
| `plan_expiry_seconds` | Integer, 1 to 604800 | None | Yes | built |
| `record_dir`, `record_file_bytes` | Allowed and ignored, as in the base design | | No | built |
| `check_deadline_seconds` | Integer, 60 to 3600 | 900 | No | built |
| `profiles_dir` | Absolute path | `/etc/seawall/profiles` | No | not built yet |
| `watch_hours_default` | Integer, 0 to 72 | 0 | No | not built yet |
| `[advisories]` | Table, [check_library_advisories.md](check_library_advisories.md) | The defaults of its keys | No | built |

### Record

The check library brings version 2, domain assessment version 3, and models and local operation version 4 ([models_local_operation.md](models_local_operation.md#record)).
Version 5 brings the kind `decline` for a declined plan.
The gateway writes new lines as version 5 today.
Version 3 keeps every kind, state, field and reason of version 2, version 4 keeps all of version 3, version 5 keeps all of version 4, and lines of the earlier versions stay valid.
Version 2 is defined below in full, and the reader and `scripts/verify_chain.py` accept all of it, so a part that comes later writes lines that today's reader accepts.

*   **Version per line.** `crates/evidence` has `VERSION` (the version of new events, 5 today) and `MIN_VERSION = 1`.
    `Event` has a field `version`, set to `VERSION` by the caller for a new event and to the line's `v` by the reader.
    The writer writes each event's own `version` in `v`, so a record holds version 5 lines after older ones.
    The reader and `verify_chain` accept every `v` from `MIN_VERSION` to `VERSION` and check each line's kind, state and fields under the rules of its own version: `Kind::allows(version, state)` and `Kind::exists_in(version)`.
    `scripts/verify_chain.py` does the same with one table per version.
    The 13 keys and the chain do not change.
*   **Kinds**, version 2: the 8 of version 1, `control` among them, and `run`, `read`, `exception` ([check_library_profiles.md](check_library_profiles.md)) and `data_import` ([check_library_advisories.md](check_library_advisories.md)).
    As in version 1, only `check` and `outcome` lines carry a state.
    Every field and reason of the four kinds below is defined, so the advisories and the exceptions only write lines that the reader and `scripts/verify_chain.py` already accept.
*   **`decline`**, version 5: `component` `gateway`, `action` `fix_decline`, no state, `target` the target's name and `corr` the plan id.
    `outputs` hold the plan with its `block` and `block_sha256`, and `commands_sha256`, the SHA-256 of the commands by hand that the command line printed.
    The approver is in `inputs.caller` and the reason in `inputs.request.reason`.
    An older reader refuses the line, so it never counts a decline as an approval.
    `check` lines of version 5 can have `not_changed_by_seawall` and `not_changed_by_seawall_more` ([evidence-schema.md](../evidence-schema.md), "Declined findings in check lines").
*   **States**, version 2: the check states of version 1.
    The outcome states of version 1 and `not_started`, `watch_passed` and `watch_failed`.
*   **New fields live in `outputs`.** `run`: `phase` (`started`, `complete` or `stopped`), `targets`, `profiles`, on the `started` line `hosts` (`host`, `port` and the fingerprint `host_key` of each target), and on the `complete` or `stopped` line `advisories` (the SHA-256 of the advisory data that the run used, by release).
    `read`: `fact`, `argument`, `status`, and `value` when it is at most 16 KiB, or `value_head` (its first 16 KiB), `bytes` and `sha256`.
    `check`: `profile`, `reads` (the `seq` of each read line used), `results` (at most 200 items, or 500 for packages, then `result_count`, each value in the form of a `read` line), `reason`, `exceptions` (the `seq` of each exception line that covered items at write time) and `uncovered_items` (the item keys that no exception covered then).
    `exception`: `component` `gateway`, `target` the target's name, `corr` a new correlation id per request, `action` `add` or `remove`, `inputs` with `check`, `items` (a list of item keys, or `["*"]` for every item), `reason` (1 to 600 characters), `expires` (a date, `YYYY-MM-DD`) and `by` (the approver's user name) for `add`, or `exception` (the `seq` of the line it removes), `reason` and `by` for `remove`, and `outputs` empty.
    Expiry writes no line: it is evaluated at answer time.
    `data_import`: `component` `gateway`, `target` the release (`debian-13`, `ubuntu-24.04`), `corr` per import, which is the run's id for an import in a run, `action` `import`, `inputs` with `generation` (the folder name), `outputs` with `url`, `sha256`, `fetch_time`, `feed_time` (or `null`), `data_time`, `entries`, `form_version` (1 for data by source package, 2 for data by RPM package), and `older_than` only when the data replaces newer data: the `data_time` of that newer data.
    `approval`: `key_id`, `key_fingerprint`, `block_sha256`, `signature`, `watch_hours`.
    Plan lines: `block`, and on the `approval` and `intent` lines `before`, when the health checks of the plan compare the state from before the step ("Health types").
    The `outcome` line of an apply: `health`, with `health`, `argument`, `passed`, `reason`, `item` and `detail` for each health check that ran, and `after` for a check that compares the two states.
    [docs/agents.md](../agents.md), "The state before and after the step", gives the form of `before`, `after` and `item`.
    Gate lines: `expected` (`{"current":{"x86_64":<hex>,"aarch64":<hex>},"previous":{...}}`), `helper_arch`, `helper_version`, and on the passing gate line of `scope_check` only, `approver_keys` (`{"missing":[<key id>...],"revoked":[<fingerprint>...],"invalid":<reason or null>,"error":<reason or null>,"detail":<text or null>}`), the key findings of "Approver-signed plans" with key ids and fingerprints only.
    Version 1 gate lines keep `expected` as one hex string ("The checksum files in code").
    `placed`: `files`, the paths a step wrote.
*   **Reasons**, version 2, in `outputs.reason`: `requirement_not_met`, `scan_incomplete`, `owner_lookup_failed`, `deadline`, `helper_too_old`, `read_failed`, `cannot_tell`, `unexpected_value`, `fix_not_yet_available`, `profile_invalid`, `no_advisory_data`, `advisory_data_stale`, `run_stopped`, `stopped`, `plan_expired`, the signature reasons of "Approver-signed plans", `not_allowed_here`, `allow_file_invalid`, `busy`, `port_lost`, `unit_lost`, `value_differs`, and for the advisories and the exceptions `advisory_parse_failed`, `unknown_check`, `unknown_item`, `exception_invalid`, `profile_unknown` and `owner_lookup_failed`.
    `docs/evidence-schema.md` lists them with their kinds.
*   **Size.** Estimate for one full `strict` run of one target: about 250 read lines of about 450 bytes, four or five capped at 16 KiB, and 342 check lines of about 500 bytes, about 390 KiB.
    About 8 MiB for 20 targets.
    The base design's rotation at 16 MiB holds.
    If `status` on a record of 1 GiB takes more than 30 seconds, the owner decides on an index, which the base design rejected.

### Threat model

The base design's table holds, with these changes:

| If this is compromised | The attacker can now also | The attacker still cannot |
| --- | --- | --- |
| The gateway service | Read more facts: account names and shells, group members, sudo rules without arguments, PAM stacks, setuid files, installed packages, listening ports, units. Narrow a scan with excluded paths, which the read line records. Build plan blocks for approvers to sign | Read a password hash, a key, a credential or a file outside the tables. Run anything but the helper's modes. Apply a change: it has no approver key |
| The executor service | Reverse or keep (confirm) changes that an approver signed. Run `reverse --boot` | Apply an unsigned or altered plan, replay a signed one, or use it on another target. Run an arbitrary command. Follow a symbolic link to another file |
| The tool machine's root | Everything above. When an approver signs on the tool's machine with a key file, steal that key and passphrase and sign any table entry. When an approver signs here with a hardware key, pass a block of its choice to the key at each touch | Sign without the key when approvers read and sign the block off the machine. Copy a hardware key |
| An approver's key | Sign any plan for every target where it is enrolled, until it is removed there | Reach a target without the gateway's and executor's keys, or apply a step outside the tables |
| A check file in a merged pull request | Name a table entry that approvers then sign. Turn a finding into a false clean through a wrong comparison | Reach a target without the helper's tables and a signature. A pull request needs review, the range test, and for a table change always a review of its plan (AGENTS.md rule 3) |
| The helper has a flaw | Possibly run code as root on that target. In the check service, the file reader or the SSH reader only read files, and in the firewall reader change the firewall and the network, and read the private keys of WireGuard ([seawall.md](seawall.md), "Threat model") | |
| Advisory data | See [check_library_advisories.md](check_library_advisories.md) | Change a target |

Every step type runs under the lock-out guard, with the boot-time reverse.
The doc comments of `crates/protocol/src/tables.rs` give, per table entry, the worst effect of a signed change, such as `net.ipv4.ip_forward` to 0 stopping routing on a router.
The approver reads the same text on the fix card, from the recipe whose checksum the block holds.

The Rust helper removes shell parsing from root code.
It adds a dependency surface: `rustix`, `sha2` and `ed25519-dalek` run as root in the fixes, and `seccompiler` in the SSH fix and the firewall fix.
`cargo deny` and AGENTS.md rule 20 apply to them, and O4's outside review covers them.

### Testing

**In `scripts/check.sh`, with no range:**

*   `crates/protocol` unit tests: every argument form at its edges, every parser on its fixtures (drop-in order, `@include`, `@includedir`, globs in `sysctl.d`, line continuations), every secret in the fixtures left out, the plan block's form, `SSHSIG` parsing, and Ed25519 and hardware-key signatures checked against fixed vectors made with `ssh-keygen -Y sign`.
*   **Generated input.** `tests/generated_tests.rs` of `crates/protocol`, `crates/advisories`, `crates/checks`, `crates/copy-rules`, `crates/domain` and `crates/lock-lab` runs every reader of server text on inputs that `crates/generated-input` makes with a fixed seed.
    On an edited fixture, a reader must not panic, must stay within a limit of time and memory, and must give the same result twice.
    On a built text, whose right value is known, each built line must be in the value, or the read is an error.
    The readers of `nft list ruleset` also get texts that are made to be slow or large, such as chains that jump to each other many times, and each must give its exact value within 10 seconds of processor time and 64 MiB.
    A ruleset with quotes, commas, blanks, braces and line ends in its names and texts must be unclear, or close nothing that plain names leave open.
    The reader of the RPM database has its generated tests in `crates/protocol/tests/rpmdb_tests.rs`: built files with known rows, and built files with changed bytes.
    [CONTRIBUTING.md](../../CONTRIBUTING.md), "Add a reader", says how to run more inputs.
*   `crates/helper/tests/refused_input.rs`: every refused case of the base design and of every new fact, step and signature reason, run on the library's argument and plan checks, on every host.
    The cases are in `crates/helper/tests/common/`, with one file for each fact or group of facts and the number of cases of each fact, so a fact with no cases fails.
    A declared fact has two cases, alone and with a word, each refused as an unknown fact.
    `crates/helper/tests/binary.rs`, Linux only: runs the built binary on each refused case and checks exit 64, no standard output and one stderr line, and on each accepted case, read-only or write, and checks that its exit is not 64.
    As root, it fails unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set, and then it leaves out the accepted write cases, says so and fails when `CI` is set.
    The unit tests of `crates/helper/src/inspect/packages.rs` compare the package list with that of `dpkg-query`, both on one copy of the status file.
*   `crates/helper/tests/linux_only.rs`, on every system but Linux: says how many tests of the helper run on Linux only.
*   `crates/helper/tests/dependencies.rs`: the direct dependencies.
*   `crates/protocol/tests/recipe_tests.rs`, on every host: the programs, words, texts, files and modes of each recipe and its undo, compared with literal values.
    Also that each part of a recipe is in its checksum.
*   The unit tests of `crates/cli/src/commands/screen.rs`: each statement of a fix card is a value of the recipe or of the plan block, or has the mark `(not signed)`.
    Also that a terminal that fails approves nothing.
*   `crates/cli/tests/cli_tests.rs`, `fix_approve_shows_the_saved_screen`: the terminal output of `fix approve` for the three fixes, compared with the files `crates/cli/tests/fixtures/screen-*.txt`.
    Enter is the answer there, and nothing is signed or sent.
    `fix_approve_answers` gives each other answer, a key pressed too early and Ctrl-C.
    `a_plan_that_is_not_pending_gets_no_card` covers a plan that another approver applied before.
*   `crates/helper/tests/runner_only.rs`, on every host: only the runner starts a program or changes a file for a step ("The Rust helper").
    Planted faults in the same file prove that it refuses each side door that it knows.
*   `crates/helper/tests/fixtures/fix-calls.txt`: the calls, syncs, reasons and files of the three fixes, from the code before the recipes.
    The runs of `reverse` have a later order, with the restore before the stop of the timer.
    So have the runs of `apply` of the firewall step, with the table folder before the saved state.
    The undo of the firewall step tries its delete again there, and has reasons of its own.
    The unit test `calls_and_files_are_those_of_the_old_list` of `write.rs`, Linux only, compares the helper with this list, also with each call and each sync failing in turn.
*   `crates/helper/src/write/by_hand_tests.rs`, Linux only: the commands of `seawall fix manual`, against the helper.
    `same_calls` runs the printed text in `/bin/sh` with stand-ins for the programs, and compares its calls, inputs and files with those of the helper, but for the listed differences.
    For a call that only the text makes, it checks the call before it and the files of `/etc` that it finds.
    The sync of `/root` must also find the whole undo there.
    `a_broken_recipe_is_found` changes one word, line, mode, call or place at a time, and each change must fail that comparison.
    Other tests there run the text a second time, after its undo and after its timer, also with deletes of the table that fail.
*   `cargo run --locked -p xtask -- helper-build`: the helper and its checksums.
    The job `helper-compare` of `ci.yml` checks that the build is reproducible, as "Why the bytes match on every host" of [crates/xtask/README.md](../../crates/xtask/README.md) explains.
*   `cargo run --locked -p xtask -- release-check`: builds the gateway as packaging builds it and fails when the binary contains any test-only name (`SEAWALL_TEST_NOW`, `SEAWALL_TEST_FAULT`, `SEAWALL_TEST_WATCH_INTERVAL_SECONDS`, and every later name with the `SEAWALL_TEST_` prefix), so the `test-faults` feature never reaches a release.
*   `crates/checks` tests: the format and its refusals, unique ids and no `requires` cycle among them, every comparison, the evaluation of a check, its plans, the built-in and custom profiles and `counts_as_accepted`, and `plant_tests.rs`, which evaluates every check on the planted and clean values of its entry in `range/plants.toml` for each distribution it lists, so a new check needs no new test.
    `comparison_tests.rs` tries every comparison of `fixtures/comparisons/common.txt` on every fact that the helper reads, and the file of each fact there names those that fit.
    Some tests hold a fixed list of the checks, and a new check is added to them ([CONTRIBUTING.md](../../CONTRIBUTING.md), "Add a check").
    The tests of the area files check that each table key exists and that a check uses every table entry of an implemented step.
*   `crates/evidence` tests: `lines_are_checked_under_their_own_version` (a line with a kind or a state of a later version is refused, and a version 2 `read` line is accepted, also as versions 3 and 4), `event_version_round_trips` (`Event.version` round-trips through write and read, and a lower version after a higher one is refused), and the tests of the four fixed samples, three of which hold lines of more than one version.
*   The tests of the companion documents.
*   The TLA+ model `specs/SignedPlans.tla`, with `specs/FixFlow.tla` and `specs/Record.tla`, checked by `everystate test specs/suite.json` in the step `specs` ([specs/README.md](../../specs/README.md)).
    `OnlyValidPlansApply`: an expired, altered, unsigned or replayed block never applies, also with two applies at once and a helper restart between the check and the apply.
    `OnlySignedBlocksClaim`: only a block that an enrolled key signed gets a nonce file.
    `OnlySignedRecipeApplies`: a helper with another recipe than the signed one applies nothing.
    `RevokedKeyStops`: the gateway sends no block of a revoked key, neither in `fix_approve` nor in a `cancel`, at a start, after a failed `apply` or for a `fix_settle`.
    Seeded configs show the violation of each: no signature check, no nonce file, no second clock read under the lock, the revoked keys read once, a recovery that does not read them, a `cancel` that claims nothing, a `cancel` without the checks, and an `apply` that does not compare the recipe.
    `specs/FixFlow.tla` also models a restart of the gateway: a plan that recovery settles as `failed` or `reversed` has no step that stays applied.
    It models the settlement of a failed `apply` in the running gateway too, and a seeded config without it shows a late copy that applies after `failed`.
    It models `fix_settle` with a late copy, a crash, a restart and a second plan of the target, and `specs/Record.tla` checks that no plan is settled twice.
    A seeded config for each guard of the claim shows its violation.

**In the `integration` workflow, next to the range:** in the leg `aarch64`, `scripts/check-integration.sh` runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl`, with `qemu-aarch64` as the target runner and the binfmt entry of `qemu-user-binfmt` (`helper-test` in [crates/xtask/README.md](../../crates/xtask/README.md)), so the aarch64 helper runs its tests.

**In the `integration` workflow, after the range:** in each leg with the fix cases, the step `conform` of `scripts/check-integration.sh` converts the record of the fix cases of the range test with `seawall-record-trace` (`crates/record-trace`) and checks it against `specs/Record.tla` and `specs/FixFlow.tla` with `everystate conform`.
The `signed-plans` case sends its plans to the helper directly as `seawall-write`, not through the gateway, so it writes no record line.
It writes one line per helper call to `<dir>/signed-plans-record/signed-plans.jsonl` instead, and the step converts those lines into one trace and checks it against `specs/SignedPlans.tla`.
[docs/runs/signed-plans/](../runs/signed-plans/README.md) holds the record of a CI run of the range with signed approvals and the reason that each refused plan of `signed-plans` returned.

**On the range.** The range has twelve machines, three for each distribution.
`debian-planted`, `debian-clean`, `ubuntu-planted` and `ubuntu-clean` keep the base design's names, ports 2201 to 2204 and plants, and `debian-default` and `ubuntu-default` are on 2205 and 2206.
The machines of Debian 12 and Ubuntu 22.04, such as `debian12-planted` and `ubuntu2204-clean`, are on 2207 to 2212.
Each has 1 GiB [Assumption A4].
A plant that conflicts with another, such as "no time daemon runs" and "two time daemons run", goes into a named variant.

The Rust test `seawall-range-test --run <run folder> [--distribution <d>] [--case <name> | --cases <name>[,...]] [--built <folder>] [--out <folder>] [--export <folder>] [--bless-expected]` (crate `crates/range-test`) holds the range cases, so the range has one test program.
`seawall-range-test --build <folder>` makes only the programs of the case `build`, which a later run takes with `--built <folder>`.
[crates/range-test/README.md](../../crates/range-test/README.md) gives each case.
It talks to the gateway and the command line that it builds from the tree.
The fix cases and `refused-forced` read each fact and `pending` through the helper's `inspect` as `seawall-read` over SSH, as the tool sees it, and `guard-reverse`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `state-kinds` and `by-hand` apply their steps as `seawall-write` over SSH.
Only `helper-checksum`, `signed-plans`, `hardware-keys-only`, `default-expected`, `fix-closes`, `firewall-persist`, `firewall-reads`, `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `state-kinds`, `by-hand`, `decline`, `way-in`, `way-in-cut`, `way-in-old`, `check-service`, `validation`, `setup` and `feed-service` use the admin channel of "Range formats", which exists only on range machines.
`helper-checksum` changes the helper of its machine through it and puts the first file back.
The next four and `state-kinds` read machine state through it, `hardware-keys-only` also changes the approvers file through it, `firewall-persist` reboots its machines and runs `systemctl` through it, `firewall-reads` replaces its table through it, and `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, the three cases of the way in and `check-service` run their scripts through it.
`by-hand` runs the printed commands through it, and reads and reboots its machines through it.
`decline` runs the printed commands through it too.
`validation` asks about its port, reads the SSH log, reboots its planted machines and puts them back through it.
`setup` and `feed-service` send their files and run their scripts through it.
After a failure, `firewall-persist`, `firewall-reads` and `by-hand` also read the state of their machine through it.
After a failed case, the program also reads the state of the apt jobs of the `default` machines through it.

| Case | What passes | Status |
| --- | --- | --- |
| `signed-plans` | On `debian-planted`: a plan signed with the range's test approver key applies. An unsigned plan, a plan with changed arguments, a plan past its `not-after`, the same signed plan sent again after its reverse, a plan signed by a key that is not enrolled, and a plan for another target's host key are each refused with exit 64 and their reason, and the SHA-256, mode, owner and inode of the step's object are unchanged | built |
| `hardware-keys-only` | On the machine of `signed-plans`, with the line `hardware-keys-only` and an emulated hardware key in the approvers file: a plan signed by the range's key file is refused with `key_unknown`, and with `approvers_file_invalid` when the file also lists that key. A plan signed by the emulated hardware key applies and reverses. The case puts the first approvers file back | built |
| The cases of the former check and fix range tests | As in "Verification Plan" of [docs/designs/seawall.md](seawall.md), with signed approvals: each fix approval and each direct guarded `apply` is signed with the range's approver key. A fix approval goes through `fix export` and `fix approve --signatures`, because the range has no terminal and its key has no passphrase | built |
| `default-expected` | Every check on each `default` machine has its expected state. The check run makes exactly one connection to `seawall-check.socket`, and the journal of the machine gets the `call` line and the `exit` line of that call | built |
| `full-check` | Every check that does not read `scan` is `finding` on the `planted` machine and `clean` on the `clean` machine of each distribution it lists, with the expected states from `range/plants.toml`. A check that `range/plants.toml` marks `not_on_range` has one line in any state | built |
| `full-check` on the variants | Each check that a variant plants has the expected state of the variant | not built yet |
| `fix-closes`, the timed check | A full `strict` run of `debian-planted` without `scan`, after the first fix of the machine, takes at most 120 seconds and makes exactly one connection to `seawall-check.socket`. While no check of the library reads `scan`, the case runs the whole profile | built |
| `scan` | The planted setuid, world-writable, sticky, unowned and `DynamicUser` files give the right classes. 200000 planted files under `/srv` give `complete` within 240 seconds. An excluded path is not walked | not built yet |
| `fix-<step type>` | For every step type, the base design's three included: the fix closes the finding. The reverse restores the fact and the SHA-256, mode, owner and inode of every object. A forced failure of each health type reverses it | not built yet |
| `guard-reboot` | A signed `sysctl_set` of a `net.` key and a signed `firewall_default_drop` without the tool's port, each followed by a reboot inside the guard delay: after the boot, the change is reversed and the tool's port answers | not built yet |
| `firewall-persist` | On each `planted` machine, a signed `firewall_restrict_port`: a reboot before `confirm` removes the rule. After `confirm`, the rule is in force after a reboot, after a start, a reload, a restart and a stop of `nftables.service`, and with a bad file beside its own. After `reverse` and a reboot, neither the table nor the file is left | built |
| `firewall-reads` | On each `planted` machine, a confirmed `firewall_restrict_port`: the port is `restricted` in each of 2000 reads beside replacements of the table, and open after `reverse` | built |
| `firewall-reload-idle` | On each `planted` machine, a confirmed `firewall_restrict_port`: no connection from an address outside the list gets through during 300 reloads and 40 restarts of `nftables.service`. No read of `listening` gives `allowed` beside them. Without `00-seawall.conf`, connections must get through, so the case can see a gap | built |
| `firewall-reload-busy` | The same as `firewall-reload-idle`, under load | built |
| `firewall-load-tables` | The same as `firewall-reload-idle`, with the same control, beside 2,000 runs of `load-tables` in place of the reloads and restarts. The operator's rules and the table load after each fault: a file with an error, a missing helper, a held lock, other drop-ins, a path of the operator and an `include` in a file outside `/etc`. With a table file or a table folder that its group can write, the table is missing after a reload, a restart, a stop and a start, the port is `allowed`, `seawall-firewall.service` is `failed` and the journal names the table, the port and the reason, while `nftables.service` does not fail. After the repair and a restart of the unit, the port is `restricted` with no reboot. With the drop-in from before, both services stay `active`, so the case can see the fault. When something deletes the table after a load, once or 5 times, it is loaded at the end and the unit is `active` | built |
| `state-kinds` | On each `planted` machine: a block that is signed for one kind of fix is refused with `plan_mismatch` for the step of another kind, by `apply` and by `apply cancel`. A cancelled block of each kind is `used`. An applied plan of each kind has its state, its nonce and its name in the folders of its kind, with the owner and mode of each. `seawall-read`, `seawall-write` and `nobody` cannot open the lock. `pending` lists each plan until its reverse. The reverse of an account plan and of a firewall plan works also when the name of the plan is gone | built |
| `by-hand` | On each `planted` machine, the three fixes of Seawall and then the commands of `seawall fix manual` for the same plans: the drop-in, the account, the rules and the facts are the same in both forms, after the change and after a reboot, and as before after each undo. The hand-made table is loaded after a start, a reload, a restart and a stop of `nftables.service`. The unconfirmed SSH and firewall commands are undone by their own timers. After the printed undo, no file of them is left | built |
| `decline` | On each `planted` machine, for each of the three fixes of Seawall: a plan is declined, its approval with a valid signature is refused with `plan_not_pending`, and the printed commands make the change. The next check is `clean` and says that Seawall did not make the change. After a restart of the gateway, each approval is refused with `unknown_plan`, and the check still says it with the same time. The printed undo gives the facts from before | built |
| `way-in` | On each machine: the sockets have the state, group and mode of helper/install.md. `seawall-read`, `seawall-write` and `nobody` reach only the sockets of their own, and no account can change its key file or login folder. A killed service gives exit 4. A live one has a time limit of 5 minutes. After 300 connections in 2 seconds, `seawall-check.socket` is active and answers | built |
| `way-in-cut` | On each `planted` machine, on all of them at the same time: the SSH connection of a signed `apply` with a guard delay breaks while the `apply` waits for the lock. The change appears, and the timer reverses it | built |
| `way-in-old` | On one `planted` machine, with the key lines, the `sudo` rule and the home folders of an earlier version beside the new helper: every call over SSH exits 64 with the reason. The case puts the new way in back | built |
| `check-service` | On each machine, on all of them at the same time: a batch of every built fact through `seawall-check.socket` has the statuses and values of the helper as root, with closed files, an sshd drop-in of mode 0600, a home folder in `/var/tmp` and a folder of `PATH` in `/tmp`. A service whose inner control group is named `ssh.service` keeps its own name in `listening_ports`. The three readers refuse each word and path outside their lists, and a closed path gives "cannot read". A service with one right too many or too few, another user or no filter answers `sandbox_missing`, and so do the SSH fix and the firewall fix with another capability, another user, all of `/proc` or the real `/run`. The programs that the SSH fix, the firewall fix or the undo of one starts can make no call that signals, slows or looks into another process, against a process of root, one of the account of the firewall fix and one of another account. An attack program in the place of the helper, in each service of the reads and in those of the SSH fix and the firewall fix, can do exactly what the table of docs/threat-model.md says | built |
| `setup` | On each `planted` machine, after its install is saved and removed: `seawall-setup` and the commands that it prints leave the same paths, owners, modes, contents, accounts and socket states, for each choice of the parts. After "no" to part 1 and after each printed undo, the machine is as before. A read through a missing part fails. A start of fwupd in the middle of the case changes no result, and one changed file mode below `/etc` fails the comparison. The case puts the install back | built |
| `feed-service` | On each `clean` machine: the packaged download of the security data runs with every limit of its unit, the gateway reads what it writes, and the case removes both. [check_library_advisories.md](check_library_advisories.md), "Fetch and conversion", describes the units | built |
| `two-keys` | Two `config_set` plans on two keys of `login.defs`: the second gets `busy` until the first is confirmed, and each reverse restores its own bytes | not built yet |
| `group-run` | Three signed plans with a forced health failure in the second: the first applied, the second reversed, the third `not_started` | not built yet |
| `allow-file` | With an allow file that lists one setting id, the helper refuses another with `not_allowed_here`. An invalid allow file refuses every `apply` | not built yet |
| `restart-queued` | Plans that wait in a group when the gateway restarts get `not_started` lines | not built yet |
| `symlink-swap` | A log file replaced by a link to `/etc/shadow` between apply and reverse: the reverse exits 2 and `/etc/shadow` keeps its mode | not built yet |
| `delayed` | A unit planted to crash 30 seconds after start: `units_unchanged` fails on `auto-restart` or `NRestarts`. `kmod_disable` of `squashfs` is refused while `snapd` runs. A target under `firewall_default_drop` renews its DHCPv4 lease | not built yet |
| `watch` | A fix with a 1-hour watch and a forced health failure at the second watch run is reversed, with `watch_failed` | not built yet |
| The cases of the companion documents | As in [check_library_advisories.md](check_library_advisories.md) and [check_library_profiles.md](check_library_profiles.md) | not built yet |
| `refused-forced` | On each `planted` machine, every refused case of `refused_input.rs`, sent through the forced commands of both accounts, gets exit 64. On each `clean` and `default` machine, the first case does, for each account. With `SEAWALL_CHECK_ALL=true`, as in the daily run and before a release, every machine gets every case | built |
| `copy-shelf` | `seawall-copy-fetch` puts the packages of each `default` machine on a shelf, from the real archives, or names each gap. The name of a made-up in-house package is in no request. Only `--case copy-shelf` runs it, in the jobs `shelf` of `copies.yml`. It has 60 minutes for all machines | built |
| `helper-checksum` | On the `clean` machine of the first chosen distribution, the helper gets one more byte through the admin channel, and the gateway of the tree refuses the machine with `helper_checksum_mismatch`. The case puts the first helper back, also after a failure | built |
| `validation` | Only with `--case validation`, on each `planted` and `clean` machine: two fixed questions from the network, which login methods the SSH server offers and whether port 8080 opens. On a `planted` machine, the answers are `yes` before the fixes of `ssh-password-login` and `management-port-public`. After the fixes and after a reboot, SSH offers no password, and the port opens only from an allowed address. After the undo, the answers are as before. With password login off in the files alone, the server still offers it. On a `clean` machine, each answer is `no`. Any doubt is `not known` and fails the case. At the end, each check state and planted fact is as before, but for what a restart changes by itself | built, no range run yet |

**Test-only switches.** `crates/gateway` has a Cargo feature `test-faults`, off by default and never passed by packaging, with the test clock `SEAWALL_TEST_NOW` ([check_library_profiles.md](check_library_profiles.md)).
`SEAWALL_TEST_FAULT=<health type>[:<run>]` makes that health type fail once, at the given watch run.
`SEAWALL_TEST_WATCH_INTERVAL_SECONDS` shortens the watch interval.
`seawall-range-test` builds a second gateway with the feature.
These two switches and the second gateway are not built yet.

**CI size.** On a pull request and in the merge queue, the `integration` workflow runs the machines in up to eight legs of a matrix.
The table `range_legs` in `scripts/check-integration.sh` divides the cases over four legs: `gateway`, `services`, `restarts` and `reload`.
Each one runs twice: as `newest-<name>` with Debian 13 and Ubuntu 24.04, and as `older-<name>` with Debian 12 and Ubuntu 22.04.
A leg of `gateway` or `services` has six machines, and one of `restarts` or `reload` has the two planted ones.
The merge queue runs all of them, and a pull request only the parts of the cases that its change can affect ([seawall.md](seawall.md), "Test range").
Each leg gets its picked cases as `--cases` of `seawall-range-test`.
The job `programs` of the same run builds the programs of all these legs once, while they start their machines (AGENTS.md, "The integration check").
A leg checks the commit, the run and the SHA-256 of each program, and never builds one in its place.
The parts and their cases are a table in `scripts/check-integration.sh`.
The daily run and the run before a release have the legs `newest` and `older` instead, with every case in one order on six machines each.
The aarch64 tests of the helper have a leg of their own, `aarch64`, and so has the domain range, `domain`.
Each leg with machines passes its distributions as `--distribution` to `range/up.sh` and `seawall-range-test`.
Twelve machines of 1 GiB in one job come near the 16 GB of the runner.
Before the split into legs, one job with six machines, the domain range and the builds took 37 minutes in all.
Before the split of the cases, a passing leg with machines took up to 49 minutes.
The limit of a leg is 64 minutes, and 94 minutes for the undivided legs `newest` and `older`.
The last 4 of them are for the record of the leg (AGENTS.md, "The record of a leg").
The images download while the helper builds.
In the legs `newest` and `older`, the release builds run while the machines start.
The legs run at the same time, so the wall time stays that of the slowest leg.
A failed leg cancels the others.
A final job named `integration` judges every leg, so `scripts/merge.sh` still waits for one name (AGENTS.md rule 8).
Ubuntu 26.04 LTS adds three machines.

### Range formats

*   **`range/machines.toml`.** The flat grammar that `range/up.sh` reads with `awk` stays: one `key = value` per line, scalar values only (a quoted string without quotes or backslashes, a whole number, `true` or `false`).
    Each `[[machine]]` has `name`, `image`, `distribution` (such as `debian 13` or `ubuntu 22.04`), `role` (`default`, `clean` or `planted`) and `ssh_port`, and optionally `address`, `second_disk` (`true` or `false`) and `boot_kernel` (a kernel release in the form of `uname -r`).
    `up.sh` refuses any other key, the old `planted` among them, and `seawall-library plants` refuses a machine without `role`.
    The variants are not a table of this file: each is the `variant` key of its plants in `range/plants.toml`, with the `distributions` it applies to, so `up.sh` reads them there.
    `[drift.<image>]` has `url`, the image file of the distribution's newest daily build, `sums_url`, its published checksum file, and `build_url`, the file with the id of the build.
    Each image of a `default` machine has such a table.
    `up.sh` refuses an unknown key of a drift table, and a drift table without its image.
    The other headers are `[defaults]`, `[image.<name>]` and `[[machine]]`.
    An image can have the key `codename`, the release name of its apt suites, such as `trixie`.
    Each image also has the pins of the range's fixed advisory data: `planted_source`, `advisory_ids`, `kernel_fixed_version`, `kernel_advisory_ids` and `boot_kernel_old`.
    The two lists of ids are one string each, with one blank between two ids, because the format has no lists.
    `up.sh` refuses an unknown key of an image, and reads only the names of these pins.
    `seawall-library advisories-fixture` refuses an image without one of them ([check_library_advisories.md](check_library_advisories.md), "Testing").
*   **`range/scope.toml`** lists every machine of `machines.toml`, the `default` machines included, so the check of `up.sh` that both files name the same machines and ports stays as it is.
    Each target has `profile = "strict"`.
    The copy of a run lists only the machines that `up.sh` started.
*   **Roles.** `default`: `provision.sh` installs the Seawall accounts, the helper, its units, the forced-command keys, the approvers file, the guest agent of the admin channel and helper/install.md step 1 (`openssh-server iproute2 nftables sudo dbus`), the same list as [crates/checks/tests/fixtures/range/README.md](../../crates/checks/tests/fixtures/range/README.md).
    It takes them from the snapshot through apt folders of its own, so `/etc/apt` stays as the image has it.
    Nothing else changes: no timer masking, no package source change, no SSH configuration, and the image's default account stays.
    The header of the expectations file lists these differences from the stock image.
    `clean` and `planted`: the base design's provisioning, then the plant script.
    The half-installed `seawall-range-broken` entry is on `debian-planted`, after its plant script, so a clean machine stays clean for the package checks.
*   **The admin channel.** The cases `signed-plans`, `hardware-keys-only`, `default-expected`, `fix-closes` and `state-kinds` of `seawall-range-test` read machine state through the QEMU guest agent, so the SSH and sudo fixes cannot cut them off and the machines carry no extra account or sudo rule.
    `hardware-keys-only` also changes the approvers file through it.
    `helper-checksum` changes the helper of a clean machine through it and puts the first file back.
    The cases `firewall-reload-idle`, `firewall-reload-busy`, `firewall-load-tables`, `way-in`, `way-in-cut`, `way-in-old` and `check-service` run their scripts through it.
    `firewall-persist` reboots its machines and runs `systemctl` through it.
    `firewall-reads` replaces its table through it.
    `by-hand` runs the commands of `seawall fix manual` through it, and reads and reboots its machines through it.
    `decline` runs those commands through it too.
    `validation` asks about its port, reads the SSH log, reboots its planted machines and puts them back through it.
    `setup` and `feed-service` send their files and run their scripts through it.
    The other cases read state over SSH.
    After a failed case, `seawall-range-test` also reads the state of `apt-daily-upgrade.service` and `unattended-upgrades.service` on the `default` machines through the agent, and prints it.
    After a failure of `firewall-persist`, `firewall-reads` or `by-hand`, it reads and prints the state of the machine of that case too.
    Its socket is `<run folder>/<machine>.qga` on the range host.
    `range/up.sh` adds a `virtio-serial` port `org.qemu.guest_agent.0`, and cloud-init installs `qemu-guest-agent` from the apt snapshot [Assumption A15].
    `crates/range-test/src/agent.rs` speaks the agent's JSON (`guest-exec`, `guest-exec-status`, `guest-file-open`, `guest-file-read`, `guest-file-write`, `guest-file-close`), after a `guest-sync` with a random id.
*   **The QMP socket.** QEMU answers on `<run folder>/<machine>.qmp` of the range host, and `crates/range-test/src/qmp.rs` speaks its protocol.
    After a failure, `firewall-persist`, `firewall-reads` and `by-hand` read the state of their machine through it: whether the machine runs, the registers of its processors and the two values of the next point.
    It prints them and decides nothing from them.
    No case resets a machine or starts it again, so a machine that does not come back within 180 seconds of its restart fails the case.
*   **The values that a reset clears.** OVMF of edk2-stable202511, which the CI runner has, reads two values in RAM at its start: the page count of a memory map at `0x812008` and the number of processors at `0x8120c0`.
    RAM keeps its content over a reset, so the firmware can find data of the Linux before there, and then hangs before its first output ([Ubuntu bug 2175541](https://bugs.launchpad.net/ubuntu/+source/edk2/+bug/2175541)).
    `range/up.sh` gives each machine two QEMU devices `loader`, which write zero to both values at each reset, as a new QEMU process has them.
    The devices touch nothing of Linux or Seawall, because they write before the firmware starts.
    The range starts no silent machine again, because a second start can hide a fault of Seawall.
    QEMU of RHEL and its rebuilds has no device `loader`, so `up.sh` asks QEMU first, and starts the machines without the devices and with a line on standard error when there is none.
    The devices can go when no range host has a firmware of that release without the upstream fix, edk2 commit `e4f99a85`, which edk2-stable202602 has.
*   **`range/plants.toml`.** One `[[plant]]` per check id, with optional `distributions` and `variant`, `planted` and `clean` (lists of actions) and `values` (per read, `planted_value` and `clean_value`, which `plant_tests.rs` evaluates), or `not_on_range` with its reason and `values` only.
    The actions are a closed list: `write_file` (path, content, mode, owner, group), `append_line` (path, line), `chmod` (path, mode), `set_field` (path, name, field, value), `chown`, `remove` (path), `sysctl` (key, value), `systemctl` (verb `enable-now`, `disable`, `disable-now`, `try-reload-or-restart`, `mask-now` or `unmask`, unit), `useradd` (name, uid, shell, password `empty` or `locked`), `groupadd` (name), `install_package` (name, snapshot version), `remove_package` (name), which purges a package that the image has, `modprobe` (module), `second_disk` (folder, options), `boot_kernel` (version), `create_files` (folder, count), `move_aside` (path), `crash_unit` (name, seconds).
    Its loader is `crates/checks/src/plants.rs`.
    The loader refuses by name the actions of its list `NOT_BUILT` and the password `locked`.
    It also refuses an unknown key at any level and a value that the fact cannot print.
    A plant without a variant or `not_on_range` needs one or more `planted` actions.
    `sysctl` sets the running value only, so a plant writes the file of the next start with `write_file`.
    The loader refuses `/` and any path that ends in `/` as the path of `write_file`, `append_line`, `chmod` and `remove`.
    `set_field` changes one field of each entry of a name in `/etc/passwd`, `/etc/shadow` or `/etc/group`, such as the password of `root`, and the file keeps its owner and mode.
    The loader refuses another file, field 1, which is the name, a field that the file does not have, and a value with a colon, a backslash or a control character.
    The plant script fails when no entry has the name.
    A variant's plant has `planted` actions only or no action, and a read of it without `planted_value` fails on the variant.
    The plants of a variant run before the first plant that writes an entry of `/etc/passwd`, `/etc/shadow` or `/etc/group`, because an odd entry can stop the scripts of a package.
    The variant `dpkg-unreadable` of `package-below-fixed` installs the planted version, then appends a line without a colon to `/var/lib/dpkg/status` with `append_line`.
    That line is not a dpkg field, so `dpkg-query` exits 2 and the check is `check_failed` with `read_failed`, as is every other check that reads `package_version`, except `ssh-x11-forwarding-off` and `boot-auto-security-updates`.
    Both stay a finding on a planted machine.
    The first two reads of `ssh-x11-forwarding-off`, `x11forwarding` `yes` and `disableforwarding` `no`, prove its finding, and an `apt_setting` read of `boot-auto-security-updates` proves the other.
    Moving the file aside does not do it: `dpkg-query` then exits 1, the helper prints `not-installed`, and `version_below` is clean on it.
    The variant `ufw-allow-ssh` plants `firewall-ufw-rate-limit`: ufw is on, with the rules files that `ufw allow 22/tcp` writes.
    The variant `two-managers` plants `firewall-one-manager`: the same ufw beside the table of a clean machine.
    Both checks are `not_on_range` on the base planted machines, because ufw changes the state of the other firewall plants.
    The variant `no-cron-allow` plants `cron-allow-exists`: it removes `/etc/cron.allow`.
    That check is `not_on_range` on the base planted machines, because the plant of `cron-allow-perms` needs the file there.
    On this variant, `cron-allow-perms` is clean, because the file is absent.
    The variant `os-release-old` plants `boot-os-supported`: it writes `/etc/os-release` with a release past its free support.
    That check is `not_on_range` on the base planted machines, because every other check stops on another release.
    The variant `pam-modules-off` plants `pam-faillock-present` and `pam-pwquality-present`: it writes the stock `common-auth` and `common-password`, which have neither module.
    Both checks are `not_on_range` on the base planted machines, because the checks of the settings of a module need the module there.
    The variant `two-time-daemons` plants `time-one-daemon` and `time-chrony-maxpoll`: a stand-in `chrony.service` runs beside systemd-timesyncd, and `chrony.conf` has a server line with `maxpoll 12`.
    Both checks are `not_on_range` on the base planted machines, because no time daemon runs there and no server is set.
    On this variant, `time-daemon-active` and `time-servers-set` are clean, and so is `time-synchronised`, because the setup waits for the clock.
    The variant `one-file-system` plants the `-separate` checks of the mounts but `mount-dev-shm-separate`: its plants have no action, so nothing is mounted from the second disk.
    These checks are `not_on_range` on the base planted machines, because the checks of the options need the mounts there.
    On Debian 13, the image mounts `/tmp`, so the checks of `/tmp` keep their base plants and `mount-tmp-separate` has no plant.
    `second_disk` puts a folder on the second disk of the machine and mounts it from there with the options, which can be `nodev`, `nosuid` and `noexec`.
    The folder is `/var`, `/var/log`, `/var/log/audit`, `/var/tmp`, `/home` or `/tmp`.
    The disk has one ext4 file system, and each mount is a bind line in `/etc/fstab`, so the images need no partition tool and the mounts come back after a reboot.
    A plant that repeats the action of another with the same options changes nothing, and any other line for the folder in `/etc/fstab` stops the script.
    The plants of the mounts come first in the file, each folder before the folders below it, because a mount hides the files that another plant wrote before.
    The variant `no-audit` plants `audit-installed`, `audit-active` and `audit-aide-installed`: `/sbin/auditctl` is gone, `auditd.service` is masked, and the machine never gets the package `aide`.
    These checks are `not_on_range` on the base planted machines, because the other checks of the area need auditd and `aide` there.
    On this variant, the checks that require one of the three are `not_checked`.
    The plant of a check with a pattern lists its `distributions`, each an exact release, and the loader refuses it without them.
*   **`checks-library/expected/<distribution>.toml`.** One `[expected]` table of `"<check id>" = "<state>"`.
    `seawall-range-test --bless-expected` writes it from a range run, for review in the pull request.
*   **Plant scripts and the seed.** `seawall-library plants <machine> [<variant>]` ([crates/library-tool](../../crates/library-tool/README.md)) writes the script of a machine, a POSIX `sh` file of fixed commands.
    `range/up.sh` runs `cargo run --locked -p library-tool -- plants <machine> [<variant>]`, or takes the script from the folder that `SEAWALL_RANGE_PLANTS` names, for a range host without `cargo`, and copies it as `plants.sh` with the helper binary onto the machine's cloud-init disk with `mcopy`.
    The disk is 64 MiB.
    `range/provision.sh` runs the script before the helper install.
    The script installs all packages in one call, except those that depend on the order of the plants, and reloads each service once.
    At its end, it checks that each plant took effect, and a missing plant stops the setup with the check id.
    Between the two, it checks on every machine that `/dev/log` is a socket and that a line written to it reaches the journal, and stops the setup when it does not.
    Where systemd-timesyncd runs, so on each clean and default machine, it also waits up to 120 seconds for the first answer of a time server, because `time-synchronised` is a finding until then.
    Without an answer, it stops the setup.
    `second_disk = true` makes `up.sh` attach an empty raw disk image of 4 GiB from the run folder, a sparse file, with the serial `seawall-disk2`.
    Each clean and planted machine sets it, and the default machines do not.
    `boot_kernel` makes `provision.sh` install that kernel from the snapshot, make it the boot default and reboot once, and run again from a systemd unit after the reboot.
    `up.sh` waits for the second boot.
    No machine sets `boot_kernel` yet.
*   **Package sources.** The signed package lists of the image's `apt_snapshot` decide the version and the hash of every package.
    For each image with a `codename`, `range/package-lists.sh` gets the lists once for all machines and keeps them in the range folder, where a later start uses whole files without a download: `InRelease` from the snapshot archive, and each list by the SHA-256 that `InRelease` gives, from the distribution's normal archive first and the snapshot archive second.
    `range/up.sh` copies them to the seed as the folder `lists`.
    In the machine, `apt-get update` reads the seed first and the snapshot archive second, and the packages come from the normal archive first and the snapshot archive second.
    No update runs while a normal archive is a source, because it has newer lists.
    `apt` tries a download again up to 8 times, with pauses of about 2 minutes together, when the server is down or answers with an error such as 503.
    A machine of `up.sh --drift` has no snapshot and no lists on its seed, and reads the normal archives alone.
    `apt` checks the signature and every hash, and after a failed call `provision.sh` uses the snapshot archive alone.
    A failed download of the plant packages does not end the script, and neither does one that lasts longer than 300 seconds: the plant script then downloads the packages.
    On Ubuntu, all suites share one mirror list, because `apt` 2.4 of Ubuntu 22.04 sometimes mixes up the downloads of two.
    `provision.sh` marks the start of each step on the serial console, and `up.sh` prints the seconds of each step.
*   **Arguments of `up.sh`.** `--distribution <names>`, such as `debian-13` or `debian-12,ubuntu-22.04`, starts only the machines of those distributions.
    `--planted`, alone or after `--distribution <names>`, starts only the planted machines.
    `--machine <name>`, such as `debian-default`, starts only that machine.
    `--variant <name> <run folder>` stops each running planted machine whose distribution has a plant of the variant in `range/plants.toml`, and starts it from a fresh overlay with the variant's plant script.
    `--variant-end <run folder>` restores the base plants the same way.
    `--drift` starts only the `default` machines, from the drift images without the snapshot pin, after each image matches `sums_url`, fetched over HTTPS.
    It is a full start, so its run folder is `<dir>/run`.
    A new build can replace the files between two downloads, so an image that does not match gets three tries, each with a new checksum file.
    It prints the build id of each image for the drift job's issue.
    `--prepare` makes the prepared disks of the chosen machines, and `--prepared-key` prints the digest of everything that can change them.
*   **Prepared disks.** A prepared disk holds a machine after its plants, without the helper, a key or a value of one run.
    With `SEAWALL_RANGE_PREPARED=true`, a full start puts an overlay on it, and `provision.sh` sets again what a boot changes.
    A machine whose disk is missing, damaged or of another key gets the full setup, and `up.sh` says why.
    With `SEAWALL_CHECK_ALL=true`, as in the daily run and a release, every machine gets the full setup.
    The workflow `range-disks` makes the disks from `main` alone, runs every case on them and saves them in the cache of GitHub Actions.
    The checksum of the archive is in the name of an artifact of that run, and a pull request uses no archive with another checksum.
    [range/README.md](../../range/README.md), "Prepared disks", describes the key, what a disk must not hold and what a start sets again.
*   **Scratch scope files.** `seawall-range-test` writes a scratch scope file per case, so a case's profile or `scan_exclude` never changes another case.

### Keeping the library's size manageable

*   **Most checks are data.** 49 facts, 18 step types and 22 comparisons serve the 342 checks of [check_library_catalogue.md](check_library_catalogue.md).
    A new check in an existing fact and table is a few lines of TOML.
*   **Root code changes are reviewed as root code.** A new fact, step type or table entry changes `crates/protocol` or `crates/helper`.
    By AGENTS.md rule 3, a change to either crate always gets a review of its plan.
    Every target needs the new helper, and the previous-helper rule keeps reads working until it is installed.
*   **Tests over every check, with no code per check**, as above.
*   **Area files and defaults.** An area's shared distributions, profiles and exposure are written once.
*   **Shared reads.** The cost on a target grows with distinct facts, not with checks.
*   **A cap on untested checks.** At most 5% of the catalogue's 342 checks carry `not_on_range` and have no variant that plants them.
    Today the catalogue marks 31 checks, and a variant plants 17 of them.
    The other 14 are 4.09%.
    A test of `plant_tests.rs` fails when more than 5% of the checks of the library have `not_on_range` and no variant that plants them.

## Alternatives Considered

### The shell helper, one script or two

*   **Pros**: An operator can read a short shell script.
    No build, one file for every architecture.
*   **Cons**: About 5000 lines of root shell for the check library, an estimate from the shell helper's 1609 lines for 10 facts and steps against 60 here, with configuration parsing in `awk` and `sed`.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q1 in "Open Questions").

### Parse configuration on the tool's machine

*   **Pros**: The helper only prints files, and stays smaller.
*   **Cons**: Whole files leave the target, with every secret they hold.
    The record grows with file contents.
*   **Reason for Rejection**: Rejected by author: parsing in the helper sends only the value a check needs, and `crates/protocol` tests the same parsers on every host.

### Run OpenSCAP with ComplianceAsCode content on each target

*   **Pros**: Hundreds of rules for Ubuntu 24.04 and Debian exist, with CIS and STIG references, under a BSD license.
    Remediation scripts exist.
    Results in SCAP formats.
*   **Cons**: `oscap` runs OVAL content as root.
    Content from the tool's machine then decides what runs as root, which breaks CG3.
    Its remediations keep no saved state per change and have no automatic reverse.
*   **Reason for Rejection**: Rejected by author for containment and reversibility.
    ComplianceAsCode stays a reference for mapping work.

### Wrap Lynis, Wazuh's configuration assessment or CIS-CAT

*   **Pros**: Broad checks without writing them.
*   **Cons**: Each runs its own logic as root and reports in its own terms.
    CIS-CAT Pro needs a CIS membership.
    None returns the read values that the record needs.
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
*   **Cons**: The helper can no longer refuse a value.
    A signed plan still bounds the value, but a stolen approver key then sets any value on any setting.
*   **Reason for Rejection**: Rejected by author: the tables stay where neither the tool nor a key can change them.

### One file per check, or generated check files

*   **Pros**: One file per check: the base design's form, one diff per check.
    Generated files: very regular checks.
*   **Cons**: About 280 files, and a shared change touches all of them.
    Generated files make reviewers read output instead of source.
*   **Reason for Rejection**: Rejected by owner on 2026-12-18 (Q2).

### Several targets checked at once

*   **Pros**: A shorter full check of 20 targets.
*   **Cons**: It changes the base design's order of record lines.
    With one batch per target, a target takes at most a few minutes, and 20 targets fit in the re-test timer's interval.
*   **Reason for Rejection**: Rejected by author.
    If a run of 20 targets exceeds an hour, parallel targets come, with lines grouped per target.

### One helper call per read

*   **Pros**: The base design's form.
    No framing of several outputs.
*   **Cons**: About 250 `sudo` sessions per target and run, each logged in the authentication log that the library tells defenders to keep.
    Each call pays a `sudo` start.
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
*   **Cons**: Each target needs its own probe list, and a probe sent from the tool's machine needs network rules of its own.
    The fixed health types already test ports and units.
*   **Reason for Rejection**: Rejected by author.
    The watch period covers the later failures that fixed health types can see.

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

*   **Pros**: The base design's form, simpler to follow.
*   **Cons**: About 25 SSH fixes on one server mean 25 approvals and 25 passphrase prompts.
*   **Reason for Rejection**: Rejected by author: a group approval signs each plan separately, so nothing is lost.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Privacy.** The tool sends nothing about targets off its machine.
    No secret leaves a target.
*   **Load on targets.** One SSH connection and one call of the helper per target and run, and one file-system walk at the lowest CPU priority and idle I/O class, bounded by 240 seconds.
*   **Rollback.** Every reversible step has a saved state, a guard and a reverse that the range test checks object by object.
*   **Uninstall.** `seawall uninstall` lists the files that the record shows as `placed` and not `removed`, now including the drop-ins, the firewall files, the firewall boot unit, the guard boot unit and the folders `/var/lib/seawall-target/` and `/var/lib/seawall-pending/`.
    The approvers file belongs to the person who enrolled the keys, and the list names it for them.
    The target commands that `seawall uninstall` prints remove the table files, the firewall boot unit and the drop-ins of `nftables.service`, `seawall-path.conf` included.
    A firewall step that is still applied then lasts only until the next reboot.
*   **Upgrade.** The operator finishes each open plan with the old helper, as "Replace an earlier helper" in [helper/install.md](../../helper/install.md) says.
    Then they install the new helper on each target.
    Until then, the previous helper serves reads, and the executor refuses the target.
    Check ids never change.

## Risks and Mitigations

| Risk | Effect | Mitigation | What remains |
| --- | --- | --- | --- |
| A check reads the wrong value or judges wrongly | False findings or false clean results | Planted, clean and default machines on each distribution, the drift job, table-driven tests | A setup the range does not have |
| A fix breaks a service that no health type tests | Outage | Signed approval, the fix card's advice, `ports_unchanged`, `units_unchanged`, the watch period, the reverse | A service that keeps running but works wrongly |
| A fix breaks something after its watch period | Outage at a later event: `noexec` on `/tmp` at the next upgrade, `account_nologin` and a service account's monthly job | Fix card advice per setting. `account_nologin`, `noexec`, `squashfs` and `udf` are `strict` only | Depends on the approver |
| An in-place edit of a package's configuration file | The package's next update keeps the edited file and does not install its new defaults (dpkg's conffile rule), and an interactive upgrade asks a question | Drop-ins wherever a folder exists. Line edits only for `login.defs`, `faillock.conf`, `auditd.conf` and `/etc/default/useradd`, named on the fix card | The four files |
| A reboot inside a guard delay | A change that locks the tool out survives the reboot | `seawall-guard.service` reverses every unconfirmed change before the services start. The `guard-reboot` case | [Assumption A1] |
| A flush of the firewall | The port is open again | The boot unit, the drop-ins of `nftables.service`, which keep the tables through its start, reload and stop, and the `always` re-test of `firewall-seawall-tables-loaded`, which finds a table whose file is there and that is not loaded. After a load of the drop-in that failed, `seawall-firewall.service` is `failed` when its own load fails too. `apply` and `confirm` refuse a target without the boot unit or `seawall.conf` | Until the next restart of the unit or the next reboot |
| A helper change | Every target refused until reinstalled | The previous helper serves reads. `scope check` lists the targets on it | No fixes until the new helper is installed |
| A secret reaches the record | It stays in the chained record and its exports, which cannot be edited | Table-keyed reads only, fixture tests with secrets | The operator rotates the secret and records the line's `seq` in an exception note. The record keeps the old value |
| An approver key is stolen or lost | Signed changes on every target that enrolled it | Passphrase or hardware key, offline signing, revocation, plan expiry of at most 7 days | Until the line is removed from each target |
| A target's clock is wrong | Plans expire early or late | The `time` area checks the clock's sync | A clock wrong by more than the plan expiry |
| A flaw in the helper or its dependencies | Code runs as root, or reads closed files in the services of the reads | The parsers of most facts run with no right of root. Rust with no unsafe code of its own, five dependencies, closed tables, refused-input tests, a review of the plan of each change to the two crates (`crates/helper` and `crates/protocol`), an outside review | Not removed |
| The reproducible build breaks | Operators cannot compare | The check `helper-compare` of `ci.yml`, which compares a Linux and a macOS build when GitHub has a macOS machine, and `release.yml`, which publishes nothing without that comparison | A toolchain change, caught by the same check or at the latest by the release |
| The library outgrows its maintainers | Checks go stale | Data-only checks, the cap on untested checks, expectations, the drift job | One maintainer |
| The range outgrows the CI runner | The `integration` job fails or slows | Measurement of the job time, the matrix | [Assumption A4] |
| A scheduled job stops silently | Drift or feed changes go unnoticed | Each job opens an issue on failure. `CONTRIBUTING.md` lists the jobs that are built and how to re-enable them after 60 days without repository activity | A disabled job that nobody re-enables |

--------------------------------------------------------------------------------

## Additional Resources

*   [docs/designs/seawall.md](seawall.md), [helper/install.md](../../helper/install.md), [range/README.md](../../range/README.md), [docs/threat-model.md](../threat-model.md), [docs/evidence-schema.md](../evidence-schema.md).
*   [check_library_advisories.md](check_library_advisories.md) and [check_library_profiles.md](check_library_profiles.md).
*   The `SSHSIG` format: `PROTOCOL.sshsig` in the OpenSSH sources.

## Future Improvements

*   **SCAP result files**, for auditors who import XCCDF results.
*   **A setuid fix** with `dpkg-statoverride`, once a list of binaries that servers do not need is agreed.
*   **PAM stack fixes**, tried first on copies of real servers.
*   **Boot-time settings**, once a fix can include a planned reboot.
*   **More distributions.**

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files

Paths are relative to the repository root.
The parts of the check library live in `crates/protocol`, `crates/helper`, `crates/xtask`, the range test `crates/range-test` (`src/main.rs`, `src/connect.rs`, `src/tools.rs`, `src/inspect.rs`, `src/expected.rs`, `src/fixes.rs`, `src/agent.rs`, `src/console.rs`, `src/qmp.rs`, `src/reload.py`, the script of `firewall-reload`, `src/way_in.rs` with the scripts in `src/way_in/`, `src/check_service.rs` with those in `src/check_service/`, `src/validation.rs` with `src/validation.py` and `src/question.rs`, the copies suite in `src/copies.rs`, and the domain suite in `src/domain/`, whose files [crates/range-test/README.md](../../crates/range-test/README.md) describes) with the expected files in `checks-library/expected/`, the area-file format and library API of `crates/checks` (`build.rs`, `src/areas.txt`, `src/format.rs`, `src/compare.rs`, `src/library.rs` and `src/profile.rs`), the form of a benchmark mapping in `src/mapping.rs` of the same crate, the loader of the outside check files (`src/outside.rs` of the same crate), the plants of the range in `range/plants.toml`, their loader `crates/checks/src/plants.rs` and the tool `crates/library-tool`, `helper/SHA256SUMS.release`, `helper/SHA256SUMS.previous`, `crates/gateway/build.rs`, `scripts/helper-sums.sh`, `.github/workflows/release.yml`, and the approvers files and the admin channel of `range/up.sh` and `range/provision.sh`.
The explanations of the checks live in the area files, the list of the missing ones in `checks-library/explanation-missing.txt`, and their wording rules in `crates/checks/tests/explanation_tests.rs`.
The configuration loader lives in `crates/gateway/src/config.rs`.
Runs, profiles and `status` of a run live in `crates/gateway/src/main.rs`, `crates/gateway/src/check_flow.rs`, `crates/gateway/src/scope.rs`, `crates/cli/src/commands/check.rs` and `crates/cli/src/commands/status.rs`.
The current state and `report` live in `crates/gateway/src/report.rs` and `crates/cli/src/commands/report.rs`.
The rule is in the library of the gateway crate, and `crates/web` uses it too ([seawall.md](seawall.md), "11. `crates/web/`").
The signed plans also live in `crates/gateway/src/approvers.rs`, `crates/gateway/src/fix_flow.rs`, `crates/executor/src/main.rs`, `crates/cli/src/commands/key.rs` and `approve.rs`, and `packaging/approvers` and `packaging/approvers-revoked`.
The README of each crate lists its files.
A part that is not in this list names its files in its section above.

### Verification Plan

*   **Build:** `cargo run --locked -p xtask -- helper-build`, then `cargo build --workspace --locked`.
*   **`scripts/check.sh`**, by step name: `tools` (the presence and the version of each tool), `helper-sums-untracked`, `fmt` (`cargo fmt --all --check`), `helper-build`, `clippy` (`cargo clippy --workspace --all-targets --locked -- -D warnings`), `test` (`cargo test --workspace --locked`: the protocol parsers, tables and signatures, refused input, the helper's dependencies, the library, plants, evidence versions, gateway, executor, command line, and the companion documents' tests), `deny`, `gitleaks`, `shellcheck`, `docs` (`scripts/check_docs.py`), `runner`, `shell-tests`, `test-faults` ([check_library_profiles.md](check_library_profiles.md), "The test clock and the test-only switches"), `cli-check` ([models_local_operation.md](models_local_operation.md), "Reproducible release builds"), `test-ranges` and `feature-leak` ([domain_assessment.md](domain_assessment.md), "Test hooks"), `web` ([seawall.md](seawall.md), "Verification Plan"), and `release-check`.
    On a commit that already passed on the machine, it reuses the pass and runs only `tools`, `helper-sums-untracked`, `gitleaks` and `docs` (AGENTS.md, "Build and test").
    By default, it runs only the steps and the Rust tests that the change can affect.
    A pull request does the same, but runs every step when the `integration` workflow runs every part of the range for the change.
    The merge queue runs every step, unless every step passed on the pull request with the same tree.
*   **`integration` workflow:** the aarch64 helper tests under `qemu-aarch64`, `range/up.sh` with the release builds next to it, one call of `seawall-range-test --export <dir>/fixes-record --out <dir>/signed-plans-record` for each leg with the fix cases, and of `seawall-range-test` without these two options for each other leg, with `--cases` in every divided leg, the step `conform` on the record of the fix cases and the helper calls of `signed-plans`, and `range/down.sh`.
    [docs/runs/signed-plans/](../runs/signed-plans/README.md) holds the record and the refusals of one such run.
*   **Owner decisions:** CIS's answer (O5), and any lowered coverage target with its reason.
*   **Weekly:** the drift job and the advisory feed job, each opening an issue on failure.
