# Threat model

This page is for the operator who installs Seawall. It says what the tool protects, from whom, where its trust boundaries are, and which limits the M0 runs found. The design section [Threat model](designs/seawall.md#threat-model) is the source. When this page and the design disagree, this page is wrong.

## What the tool protects, and from whom

Seawall checks servers and applies a few reversible fixes. It needs access to the targets, and that access is what an attacker wants. The tool protects the targets from its own machine. An attacker with the tool's machine, a service or an operator's account reaches the targets only through the helper's modes, never with a shell.

It also protects the record. The record is the history of every check and fix. Its chain of fingerprints shows an edit against a fingerprint that the operator keeps off the machine.

It does not protect a target from attackers who already have other access to it. A closed finding does not mean that the target is secure. The design's section [What the tool claims](designs/seawall.md#what-the-tool-claims) says what a closed finding means.

## If a part is compromised

This table restates the design's table.

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The operator's account | View findings and create plans | Approve, unless the account is also an approver |
| The gateway service | Read facts from targets. Send any plan to the executor. Stop writing the record | Run anything on a target except the helper's modes. Rewrite the record before the last fingerprint stored off the machine |
| The executor service | Apply any step type to any target in reach of its key: lock listed accounts, close ports, disable password login | Run arbitrary commands on a target |
| The whole machine | All of the above | Run arbitrary commands on a target, unless the helper has a flaw |
| The helper has a flaw | Possibly run commands as root on that target | |

The remaining harm from a compromised machine is denial of service on targets, which the operator undoes with their own access.

## Trust boundaries

From the operator to the target, each boundary limits what the part behind it can ask for.

*   **The gateway socket.** `seawall-gatewayd` runs as `seawall-gw` and reads the caller's user from the socket. The groups `seawall-operators` and `seawall-approvers` decide the role. An operator can check and plan, and only an approver can approve, reverse or resume. A user in neither group has no role.
*   **The executor socket.** Only `seawall-gw` can use it. The executor reads the caller's user from the socket. It answers any other user with `not_allowed` and closes the connection before it reads a request. The executor holds the write key and runs only the helper's `apply`, `confirm` and `reverse`. A request names a target of the scope file. The host, the port and the pinned host key come from the operator's file, not from the gateway.
*   **The two SSH keys.** The gateway holds the read key for `seawall-read`, and the executor the write key for `seawall-write`. Each target's `authorized_keys` line for them has `restrict,command=`, so a key gets no shell, no forwarding and no terminal. Every command goes to the helper through `sudo -n`.
*   **The permission rule.** `/etc/sudoers.d/seawall` lets `seawall-read` run only `seawall-helper inspect`, and `seawall-write` only `apply`, `confirm`, `reverse` and the exact command `inspect helper_checksum`, which the executor's gate reads. [M0 answers](m0-answers.md#the-exact-permission-rule) has the rule and the refused attempts.
*   **The helper's argument checks.** The helper is a static Rust binary ([crates/helper](../crates/helper/README.md)). It checks every argument against fixed rules before it runs any command, and refuses anything else with exit 64. An account to lock must be in its closed list, and never root or the two Seawall accounts.
*   **The helper's code.** The helper has `#![forbid(unsafe_code)]`, as has `crates/protocol`, which holds its rules. It starts no shell. It runs each program by its absolute path, with a cleared environment. Its direct dependencies are `protocol`, `sha2` and, on Linux, `rustix` for the system calls. `cargo deny` checks them with the rest of the workspace, and AGENTS.md rule 20 keeps them at their newest release. A test of the crate fails when another direct dependency appears.
*   **The host-key pin.** The scope file pins one `ssh-ed25519` host key for each target. The gateway, and the executor before each mode, end the connection before sign-in when the key differs, so no command runs.
*   **The helper checksum.** `helper/SHA256SUMS` holds one line for each architecture: the SHA-256 of the helper binary that the tool expects. The gateway refuses a target whose installed helper matches no line. A target on the helper of the previous release passes the reads, and the gateway makes no plan for it. `helper/SHA256SUMS.previous` lists that helper. The executor accepts only a line of `helper/SHA256SUMS` before each mode and runs no mode on any other target. Anyone can rebuild the binaries from the source and compare the bytes ([helper/install.md](../helper/install.md), "Rebuild and compare").
*   **The record chain and the anchor.** Each record line holds the fingerprint of the line before. `seawall evidence anchor <file>` writes the latest fingerprint to a file that the operator keeps off the machine. [docs/evidence-schema.md](evidence-schema.md) gives the format.

## What exists in M0

M0 builds the helper, the gateway with `scope_check`, the record and the command line. M1 adds `check`, which reads facts with the read key and changes nothing on a target. M2 adds the executor `seawall-executord`, the fix flow through the gateway and the health checks. The gateway calls the executor from `fix_approve` and `fix_reverse`. No service on the tool's machine uses the write key until the operator installs the executor's unit. The executor rows of the table describe M2.

## Limits found in M0

The M0 runs found these limits. [M0 answers](m0-answers.md) names the run behind each.

*   A reboot ends the guard. The scheduled reverse is a transient systemd timer. A reboot of the target inside the guard delay removes it. The saved state stays, and `pending` lists the plan id.
*   The timer's reverse waits for the lock with no time limit. Every other run of the helper waits at most 60 seconds.
*   `account_lock` blocks new logins only. It runs `usermod -L -e 1`, so sshd refuses a password login and a key login to the account. An SSH session that is open when the step runs stays open.
*   The firewall step lives in the running ruleset only. A reboot, or a `flush ruleset` that loads `/etc/nftables.conf`, removes the table `inet seawall-<plan id>`. The re-test then finds the port open again.
*   An earlier sshd drop-in wins. sshd keeps the first value it reads, and the helper writes `/etc/ssh/sshd_config.d/00-seawall.conf`. A drop-in that sorts before it, such as `00-local.conf`, keeps its `PasswordAuthentication` value. `apply ssh_disable_password_login` then exits 1 with the target as before.
*   The last anchor limits what the chain shows. The chain shows an edit only against a fingerprint kept off the machine. Whoever controls the record folder can rewrite the lines after the last anchor.
*   The writer creates the record files with mode 0644. Who can read the record then depends on the mode of the record folder, which the install sets.
