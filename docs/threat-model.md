# Threat model

This page is for the operator who installs Seawall. It says what the tool protects, from whom, where its trust boundaries are, and which limits it has. Two design sections are the source: [Threat model](designs/seawall.md#threat-model) of the tool, and [Threat model](designs/domain_assessment.md#threat-model) of domain assessment. This page covers only the parts that are built. When this page and a design disagree, this page is wrong.

## What the tool protects, and from whom

Seawall checks servers and applies a few reversible fixes. It needs access to the targets, and that access is what an attacker wants. The tool protects the targets from its own machine. An attacker with the tool's machine, a service or an operator's account reaches the targets only through the helper's modes, never with a shell.

It also protects the record. The record is the history of every check and fix. Its chain of fingerprints shows an edit against a fingerprint that the operator keeps off the machine.

It does not protect a target from attackers who already have other access to it. A closed finding does not mean that the target is secure. The design's section [What the tool claims](designs/seawall.md#what-the-tool-claims) says what a closed finding means.

## If a part is compromised

The table restates both designs.

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The operator's account | View findings and create plans | Approve, unless the account is also an approver |
| The gateway service | Read facts from targets. Build the plan blocks that approvers sign. Send a plan that an approver signed to the executor. Stop writing the record | Apply a plan that no approver signed, or change a signed one, because it holds no approver key. Run anything on a target except the helper's modes. Rewrite the record before the last fingerprint stored off the machine |
| The executor service | Apply a plan that an approver signed, once, before its `not-after` time. Confirm or reverse an applied plan | Apply an unsigned or altered plan, replay a signed one, or use it on another target. Run arbitrary commands on a target |
| The lookup service `seawall-lookupd` | Return false DNS answers. Send DNS queries and other traffic to public addresses | Read a key or the record, or write a record line. Send traffic to a private address itself: the systemd unit denies the reserved address blocks. Ask a daemon with a socket under `/run` to do it, such as systemd-resolved: the unit hides `/run`. "The lookup socket" below gives the limit |
| The whole machine | All of the above. When an approver signs on this machine with a key file, steal the file and its passphrase, then sign any plan. When an approver signs here with a hardware key, show one plan's card and pass another block to the key. Each touch then signs a plan of the attacker's choice | Sign a plan when approvers read and sign its block off the machine. Steal a hardware key. Run arbitrary commands on a target, unless the helper has a flaw |
| An approver's key, with its passphrase | Sign any plan for every target where the key is enrolled, until a person removes its line there | Reach a target without the gateway's and the executor's keys. Apply a step outside the helper's step types |
| An area file of the check library in a merged pull request | Name a step that approvers then sign. Turn a finding into a false clean through a wrong comparison | Reach a target without the helper's rules and an approver's signature |
| The helper has a flaw | Possibly run commands as root on that target | |

The remaining harm from a compromised machine is denial of service on targets. An attacker with the executor can undo signed changes or hold them back, and the gateway can lie about facts. The operator undoes the changes with their own access. When an approver signs on the machine, the attacker can also get its own plans signed. A hardware key there stops only the theft of the key.

## Trust boundaries

From the operator to the target, each boundary limits what the part behind it can ask for.

*   **The gateway socket.** `seawall-gatewayd` runs as `seawall-gw` and reads the caller's user from the socket. The groups `seawall-operators` and `seawall-approvers` decide the role. An operator can check and plan, and only an approver can approve, reverse or resume. A user in neither group has no role.
*   **The approver's signature.** `fix_approve` needs the approver's signature over the plan block. The block names the target, its host key, the step, its words and the guard delay. It also holds an expiry and a one-time nonce. The gateway checks the signature against `/etc/seawall/approvers` and `/etc/seawall/approvers-revoked` before any target call. It refuses a key that is not enrolled, a bad signature, a revoked key (`key_revoked`), and a key of another user. The helper checks the signature again against the target's own approvers file, which Seawall never writes, and refuses an `apply` with no signature. So a compromised gateway or executor cannot apply a change that no approver signed. A key that the operator revokes only on the tool's machine still works on a target for an attacker who holds the executor. It works until a person removes the key's line there. This holds for a plan that the key signed before the revocation, until the plan's `not-after` time.
*   **The executor socket.** Only `seawall-gw` can use it. The executor reads the caller's user from the socket. It answers any other user with `not_allowed` and closes the connection before it reads a request. The executor holds the write key and runs only the helper's `apply`, `confirm` and `reverse`. A request names a target of the scope file. The host, the port and the pinned host key come from the operator's file, not from the gateway.
*   **The lookup socket.** `seawall-lookupd` runs as `seawall-lookup` and parses what DNS servers on the internet send. Its socket has mode 0660, so only root and the group `seawall-lookup` can connect. `seawall-gw` is the one member of the group. The service holds no key, and its unit hides `/etc/seawall` and `/var/lib/seawall` from it. The unit denies the reserved address blocks, and it hides `/run` except the folder of the service's own socket. Most daemons of the machine keep their sockets in `/run`. Two kinds of socket stay reachable: one in the abstract namespace, and a socket file outside `/run` and `/tmp` that the user `seawall-lookup` can open. If a daemon listens on such a socket, a taken-over service can ask it to reach a private address.
*   **The two SSH keys.** The gateway holds the read key for `seawall-read`, and the executor the write key for `seawall-write`. Each target's `authorized_keys` line for them has `restrict,command=`, so a key gets no shell, no forwarding and no terminal. Every command goes to the helper through `sudo -n`.
*   **The permission rule.** `/etc/sudoers.d/seawall` lets `seawall-read` run only `seawall-helper inspect`. It lets `seawall-write` run only `apply`, `confirm`, `reverse` and the exact command `inspect helper_checksum`, which the executor's gate reads. [helper/install.md](../helper/install.md), "4. Install the permission rule", has the rule and the refused attempts.
*   **The helper's argument checks.** The helper is a static Rust binary ([crates/helper](../crates/helper/README.md)). It checks every argument against fixed rules before it runs any command, and refuses anything else with exit 64. An account to lock must be in its closed list, and never root or the two Seawall accounts.
*   **The helper's code.** The helper has `#![forbid(unsafe_code)]`, as has `crates/protocol`, which holds its rules. It starts no shell. It runs each program by its absolute path, with a cleared environment. Its direct dependencies are `protocol`, `sha2` and, on Linux, `rustix` for the system calls. `cargo deny` checks them with the rest of the workspace, and AGENTS.md rule 20 keeps them at their newest release. A test of the crate fails when another direct dependency appears.
*   **The host-key pin.** The scope file pins one `ssh-ed25519` host key for each target. The gateway, and the executor before each mode, end the connection before sign-in when the key differs, so no command runs.
*   **The helper checksum.** `helper/SHA256SUMS` holds one line for each architecture: the SHA-256 of the helper binary that the tool expects. The gateway refuses a target whose installed helper matches no line. A target on the helper of the previous release passes the reads, and the gateway makes no plan for it. `helper/SHA256SUMS.previous` lists that helper. The executor accepts only a line of `helper/SHA256SUMS` before each mode and runs no mode on any other target. Anyone can rebuild the binaries from the source and compare the bytes ([helper/install.md](../helper/install.md), "Rebuild and compare").
*   **The record chain and the anchor.** Each record line holds the fingerprint of the line before. `seawall evidence anchor <file>` writes the latest fingerprint to a file that the operator keeps off the machine. [docs/evidence-schema.md](evidence-schema.md) gives the format.

## Which part holds which key

The gateway runs `scope_check` and `check`, which read facts with the read key and change nothing on a target. The executor `seawall-executord` holds the write key. The gateway calls it from `fix_approve` and `fix_reverse`, for the fix flow and its health checks. No service on the tool's machine uses the write key until the operator installs the executor's unit.

No service on the tool's machine holds the approver's key. By default the key is the file `~/.config/seawall/approver_ed25519`, encrypted with a passphrase. `seawall key create` writes it on the machine where the approver runs it, often the tool's machine. Root there can read the file and catch the passphrase. The approver can use a hardware key instead, which root cannot copy. To keep the key off the tool's machine, the approver runs `seawall fix export` and copies the blocks it writes to their own machine. The approver signs them there. Each target lists the keys it accepts in `/etc/seawall-target/approvers`, which a person with root on the target writes.

## What leaves the tool's machine

The gateway and the executor connect to the targets over SSH. The lookup service sends DNS queries to public DNS servers, for the names that a program asks it about. Each server on the way sees the name that is asked. No part of Seawall asks the service yet, so it sends no query today.

The program `seawall-fetch` downloads the security feeds of Debian and Ubuntu over HTTPS when the operator starts it. No service starts it yet. A request names only the public file. The server and the network see the address of the tool's machine. [crates/fetch/README.md](../crates/fetch/README.md) describes the program.

## Limits

Runs on the test range found these limits.

*   A reboot ends the guard. The scheduled reverse is a transient systemd timer. A reboot of the target inside the guard delay removes it. The saved state stays, and `pending` lists the plan id. The step stays applied, except `firewall_restrict_port`: its table is gone after the reboot, because only `confirm` writes the file that a boot loads.
*   The timer's reverse waits for the lock with no time limit. `load-tables` waits at most 5 minutes, and every other run of the helper at most 60 seconds. A start or reload of `nftables.service` flushes the confirmed firewall tables. If another run holds the lock for longer than 5 minutes then, `load-tables` does not load them again. After a reload or a restart, an active `seawall-firewall.service` runs a second load, which waits up to 5 minutes too. If no load gets the lock, the ports stay open until the next restart of `seawall-firewall.service` or the next reboot.
*   `account_lock` blocks new logins only. It runs `usermod -L -e 1`, so sshd refuses a password login and a key login to the account. An SSH session that is open when the step runs stays open.
*   A firewall fix that an earlier helper confirmed has no table file, so the next reboot removes its rule. "Keep the firewall fixes of an earlier helper" in [helper/install.md](../helper/install.md) gives the steps that write the file.
*   A firewall step needs the boot unit `seawall-firewall.service` and the drop-in of `nftables.service` on the target. `apply` and `confirm` refuse a target that lacks one. The helper asks systemd for the drop-in. It does not see a deleted drop-in file before the next `systemctl daemon-reload` or reboot.
*   A confirmed firewall step lasts over a reboot, but a person with root on the target can still remove it. A stop of `nftables.service` or a `flush ruleset` by hand removes the table `inet seawall-<plan id>`. The re-test then finds the port open again, and the check `firewall-seawall-tables-loaded` finds the table that is not loaded. The next restart of `seawall-firewall.service` or the next reboot loads the table again.
*   A power loss can interrupt `confirm` after it wrote the table file and before it stopped the timer. The rule then comes back at boot, although no `confirm` succeeded. The gateway sends `confirm` only after the health checks of the plan passed. The saved state stays, and `reverse` removes the rule.
*   A `reverse` that cannot remove the table file still deletes the table and exits 2. The rule comes back when the table files are loaded again, such as at a reboot, until a later `reverse` removes the file.
*   An earlier sshd drop-in wins. sshd keeps the first value it reads, and the helper writes `/etc/ssh/sshd_config.d/00-seawall.conf`. A drop-in that sorts before it, such as `00-local.conf`, keeps its `PasswordAuthentication` value. `apply ssh_disable_password_login` then exits 1 with the target as before. The test range names its own drop-in `10-seawall-range.conf`, so it sorts after the helper's.
*   The helper does not see firewall rules that `iptables-legacy` loaded, because `nft list ruleset` does not show them. A container run on Ubuntu 20.04, where `ufw` uses `iptables-legacy` by default, showed this. Most firewall checks then give a finding, but two can be `clean` by mistake. `firewall-ufw-rate-limit` can miss a `ufw` that does not limit SSH, and `firewall-one-manager` can miss a `ufw` beside another firewall manager. No firewall check runs on Ubuntu 20.04 yet.
*   The last anchor limits what the chain shows. The chain shows an edit only against a fingerprint kept off the machine. Whoever controls the record folder can rewrite the lines after the last anchor.
*   The writer creates the record files with mode 0644. Who can read the record then depends on the mode of the record folder, which the install sets.

Signed plans have these limits:

*   A revocation on the tool's machine does not reach the targets. The gateway refuses the revoked key at once. A plan that the key signed before its revocation can still apply on a target until its `not-after` time. This needs an attacker who holds the executor. Once a person removes the key's line on that target, the target refuses the plan.
*   The target's clock decides the expiry. A wrong clock on the target moves it.
*   An approver can sign a plan without reading its fix card.
*   A person with root on a target can enroll any key there. Seawall cannot check that enrollment.
*   A compromised executor can send a signed block twice. When the copy holds the plan id or its nonce, the gateway's `apply` exits 3. The plan then ends `unknown` with the reason `plan_in_use`, never `failed`. A copy that ended before and left no saved state gives `plan_replayed` instead. The outcome `failed` is then true, because the target is as before. When another plan's run holds the lock for 60 seconds, the gateway's `apply` claims the nonce and exits 1. A later copy then gets `plan_replayed`.
*   A `failed` outcome whose `apply` stopped before it claimed the nonce leaves the block unused. Such an outcome comes from a refusal before the mode. It also comes from a helper exit 1 or 64 before the claim, such as `getent failed`. A copy sent later can then apply the step while the record says `failed`.
