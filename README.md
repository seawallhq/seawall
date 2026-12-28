# Seawall

Seawall is a self-hosted tool for an organisation that has no security team but has a person who administers its Linux servers. It checks those servers from the inside for a small set of weaknesses that automated attackers use. It applies a reversible fix after a person approves it, and reverses the fix if a health check fails. It re-tests on a timer, and it writes every action to a record that anyone can verify without the tool. Today the tool calls no model and runs no attack agent.

## What the tool claims

The design sets five goals. Each goal makes one claim and has one limit.

| Goal | Claim | Limit |
| --- | --- | --- |
| G1 Check | The tool reports weaknesses in fourteen areas on each target: the SSH server, accounts, the login stack, the firewall, packages, services, scheduled jobs, the permissions of system files, sudo, logging, the clock, kernel settings, kernel modules, and the boot settings with the support of the distribution release. | Checks are made from inside the target. The tool does not test what is reachable from the internet. |
| G2 Fix and verify | A reversible fix is applied after approval, health-checked, reversed on failure, and re-tested on a timer. | Package upgrades are reported, not applied. A health check sees only what it tests. |
| G3 Record | Every intended action is written before it starts, and every result is one of a fixed set of states. | Edits are detectable only against a fingerprint the operator stored off the machine. |
| G4 Containment of the tool | A compromise of the tool's machine cannot run arbitrary commands on targets. | The attacker applies only plans that an approver signed. The attacker can still deny service by reversing signed changes or holding them back. An approver who signs on the tool's machine lets the attacker get its own plans signed. With a key file, the attacker also gets the key. A flaw in the helper removes this limit. |
| G5 Tested on the real path | Every range test runs through the same components a real target uses. | The range is built by the author. |

The design size is one operator and up to 20 targets per installation.

A closed finding means: a check that failed on this target now passes, at this time, with these recorded inputs. It does not mean the target is secure.

## What the tool does not claim

*   No model call or attack agent today. Model drafting of check files is in [docs/designs/models_local_operation.md](docs/designs/models_local_operation.md) and is not built yet.
*   No testing from outside the organisation's network.
*   No login attempts with guessed or default passwords against a target.
*   No fix applied without approval.
*   No package upgrade applied by the tool.
*   No copy of a server today. [docs/designs/copies.md](docs/designs/copies.md) designs one for trying a fix first, and it is not built yet.
*   No managed service, console or hosting by the author.
*   No action on a target that is not in the scope file with a matching host key.

The tool does not address the gap "nobody is on watch when an attacker arrives".

## What the tool does

*   Setup: `seawall init` creates the installation identifier and the two SSH key pairs. `seawall probe key` creates the SSH key pair for the gateway's connection to the probe of domain assessment. The probe is not built yet.
*   Setup of a server: `seawall-setup` installs the parts for the checks on a server. It asks a person for each part and its rights, or prints the commands. `seawall target setup` writes its file. No release holds the program yet, and it does not install the fixes yet.
*   Scope checks: `seawall scope check` asks the gateway to check each target over SSH. The target must answer with its pinned host key and the checksum of the shipped helper. The scope check also lists, for each target, the approver keys that it lacks and the revoked keys that it still holds.
*   Checks: `seawall check` asks the gateway to start a run of the checks of its built-in library against each target. Each target runs the checks of its profile, `baseline` or `strict`. The gateway reads each target with one SSH connection and one helper call. The command follows the run and prints the state of each check. `seawall status` prints the latest state of each check and target from the record, and `seawall status --run <corr>` follows a run again. `seawall report` prints the state of each target from its latest complete run with the profile that the scope file gives it. It lists the findings by rank, then the counts by exposure and area.
*   Domains: `seawall discover <domain>` checks the mail and DNS settings of a domain from public DNS answers. Nine checks read the SPF, DMARC, DKIM, MTA-STS and CAA records. For example, one finds a domain in whose name anyone can send mail. The command also searches public certificate logs and DNS for the hosts of the domain, and `seawall domain hosts <domain>` lists them with their addresses and owners. A tenth check finds a host name that points to a name that does not exist. The domain must be in the scope file, and a TXT record in its DNS zone must prove that you control it. The gateway makes that record with the operation `domain_add`, and no command sends that operation yet. [docs/agents.md](docs/agents.md), "The domain_add operation", says how to send it.
*   Areas: the library has 264 checks in fourteen areas. The 34 checks of `ssh` find password login and weak settings of the SSH server, such as root login or an old cipher. They also find SSH configuration files and host keys that other accounts can read or change, and weak lists of the SSH client. The profile `baseline` has 24 of them, and `strict` has all 34. The 32 checks of `accounts` read the accounts, the groups and the login settings. For example, one finds an unlocked default account such as `guest`, and one finds an account with an empty password. The 21 checks of `pam` read the login stack and the settings of its modules. For example, one finds accounts that never lock after failed logins. Another finds that new passwords can be shorter than 14 characters. `baseline` has 10 of them. The eight checks of `firewall` read the input firewall, the listening ports and the firewall tables of Seawall. For example, one finds a firewall that lets in traffic no rule allows, and one finds port 8080 open to every network. The check of `packages` finds `libde265-0` below its fixed version. The 36 checks of `services` find services that a server rarely needs, such as a telnet or FTP server. They also find old clients such as rsh, and services that fail or keep restarting. 31 of them are in `baseline`. The 25 checks of `files` read the mode, the owner and the group of system files and folders. For example, one finds password hashes that every user can read. The 11 checks of `cron` read the files, the folders and the service of scheduled jobs. For example, one finds a job folder that every user can read, and one finds a scheduler that does not run. The ten checks of `sudo` read who can become root and what sudo records. For example, one finds a rule that asks for no password. The ten checks of `logging` read the settings of the journal and of rsyslog, and the units that store and rotate logs. For example, one finds a journal that is kept in memory only. The seven checks of `time` read the time daemon and the clock. For example, one finds a clock that is not synchronised. `baseline` has five of them. The 36 checks of `sysctl` read kernel settings, both the running value and the one for the next start. For example, one finds a server that a flood of unfinished connections can block. `baseline` has 28 of them. The 15 checks of `kmod` find kernel modules that a server rarely needs, such as old network protocols and file systems. `baseline` has 10 of them. The 18 checks of `boot` read the boot loader, AppArmor, core dumps, login banners and the settings of the package tool. For example, one finds a distribution release whose security support has ended. Another finds a boot loader file that every user can read. `baseline` has 11 of them. [checks-library/README.md](checks-library/README.md) describes each check. The spec defines 17 areas ([docs/designs/check_library.md](docs/designs/check_library.md), "The areas"), and the other three are not built yet.
*   Distributions: every check runs on Debian 13 and 12 and on Ubuntu 24.04 and 22.04 LTS. On any other release of Debian or Ubuntu, only the check `boot-os-supported` runs, and the target never shows as clean. The same holds for RHEL, Rocky Linux and AlmaLinux 9 and 10, which the test range does not run yet. `seawall check`, `status` and `report` print how many checks have no rule for the release of a target. The other checks for Debian 11 and Ubuntu 20.04 LTS are not built yet. The test range does not run the helper on those two releases, so such a server can also fail the gate. [helper/install.md](helper/install.md), "Older releases", gives the limits of the helper there.
*   Fixes: `seawall fix plan` plans the fix of one finding and prints the fix card. The card says what changes, why, with which rights, what can go wrong and how to undo it. Three checks have a fix that the tool applies today: `ssh-password-login`, `default-account-unlocked` and `management-port-public`. For any other finding, the command prints advice, and a person makes the change. `seawall fix approve` shows the card again and asks, and Enter does nothing. An approver can also decline the plan there, or with `seawall fix decline`. The plan can then never run, the record keeps the reason, and the command prints the change as commands for a person. After an approval, it applies the plan through the executor service `seawall-executord` and runs its health checks. It reverses the step when one fails. `seawall fix reverse` restores the state from before the step. `seawall fix manual` prints a plan as commands that a person can run on the server, with a check and an undo. After a fix with an unknown result, a person repairs the cause, and `seawall fix settle` finds out what happened and frees the server. `seawall stop` makes the gateway refuse new plans and run no further step of a running plan, while the gateway keeps running. `seawall resume`, by an approver, lifts the stop.
*   Re-test and uninstall: `seawall retest` runs the checks behind closed findings again. It also runs those behind open findings that only a person can fix or whose plan was declined. It also runs every check with `retest = "always"`, such as the package check and the release check, on every target. `seawall uninstall` removes the tool's own files from its machine.
*   Security data: `seawall-fetch` downloads what Debian and Ubuntu say they fixed, and the gateway imports it. `seawall advisories import` makes the gateway read new data at once. `seawall advisories status` prints how old the data of each release is. No check uses the data yet.
*   What Seawall can send: `seawall model statement` prints the connections of Seawall's programs, what a prompt to a model can hold, and what Seawall does not control. [docs/model.md](docs/model.md) explains each line.
*   The verifiable record: `seawall evidence verify` checks the chain of the record. It also checks a folder made for an auditor, on any machine that has the `seawall` binary. The command that writes such a folder is not built yet. `seawall evidence export` copies the record and checks the copy. `seawall evidence anchor` writes the last fingerprint to a file that you keep off the machine.
*   The page: `seawall web` serves a page to the person who starts it. It shows the state of each server, and how that state changed in up to 30 days. For each problem, it shows what Seawall read on the server, what you can do, and which other servers have it. Each fact names its line in the record. The page changes nothing. [docs/page.md](docs/page.md) says how to open it and what protects it.
*   The helper on a target: a static Rust binary with six modes, `inspect`, `apply`, `confirm`, `reverse`, `load-tables` and `load-ruleset`. `load-tables` loads the confirmed firewall fixes again when the target boots. `load-ruleset` keeps them in force while `nftables.service` starts, reloads or stops.

The range tests run these parts on a test range of twelve virtual machines. Each of the four distributions has a planted machine with a weakness for each check, a clean machine and a machine with the stock cloud image. CI runs them on each change that touches a file outside the light paths. [AGENTS.md](AGENTS.md), "The integration check", names the light paths: any `*.md` file, `docs/` and `.claude/`.

One program, the range test [crates/range-test](crates/range-test/README.md), runs every case:

*   Its check cases run the checks and expect a finding on each planted machine and none on each clean one. The one exception is `boot-fips-mode`, which is a finding on every machine, because the kernels of the images have no FIPS mode. They also compare every check on each stock machine with the expected file of its distribution, in [checks-library/expected/](checks-library/expected/).
*   Its fix cases run each fix and its reverse. The record of one CI run is in [docs/runs/fixes/](docs/runs/fixes/README.md), and the record of a CI run with signed approvals is in [docs/runs/signed-plans/](docs/runs/signed-plans/README.md).
*   Its other cases send refused inputs through the forced commands. They also check that a machine applies a plan only when the range's approver key signed it. [docs/runs/signed-plans/](docs/runs/signed-plans/README.md) lists the reason that each refused plan of a CI run returned.

The specs in `docs/designs/` also describe parts that are not built yet. They cover more checks in the check library ([docs/designs/check_library.md](docs/designs/check_library.md), with [docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md), [docs/designs/check_library_advisories.md](docs/designs/check_library_advisories.md) and [docs/designs/check_library_profiles.md](docs/designs/check_library_profiles.md)), domain assessment ([docs/designs/domain_assessment.md](docs/designs/domain_assessment.md)), models and local operation ([docs/designs/models_local_operation.md](docs/designs/models_local_operation.md)), and copies of servers ([docs/designs/copies.md](docs/designs/copies.md)). Each spec marks what is not built yet.

[docs/install.md](docs/install.md) installs the command line and the services on the tool's machine. [helper/install.md](helper/install.md) installs the helper on each target, with the setup program or by hand.

## Links

*   The spec of the tool as a whole: [docs/designs/seawall.md](docs/designs/seawall.md)
*   The spec of the check library: [docs/designs/check_library.md](docs/designs/check_library.md)
*   Every check of the check library: [docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md)
*   The package advisories of the check library: [docs/designs/check_library_advisories.md](docs/designs/check_library_advisories.md)
*   The profiles, benchmark mappings and exceptions of the check library: [docs/designs/check_library_profiles.md](docs/designs/check_library_profiles.md)
*   The spec of domain assessment: [docs/designs/domain_assessment.md](docs/designs/domain_assessment.md)
*   The spec of models and local operation: [docs/designs/models_local_operation.md](docs/designs/models_local_operation.md)
*   The spec of copies of servers: [docs/designs/copies.md](docs/designs/copies.md)
*   The threat model, for the operator: [docs/threat-model.md](docs/threat-model.md)
*   What Seawall can send, and the model settings, for the operator: [docs/model.md](docs/model.md)
*   The libraries and tools, with their versions: [docs/dependencies.md](docs/dependencies.md)
*   How to rebuild the command line and compare the bytes: [docs/reproducible-builds.md](docs/reproducible-builds.md)
*   The Dagger and sccache pilot, with its recommendation: [docs/dagger-pilot.md](docs/dagger-pilot.md)
*   The license, Apache-2.0: [LICENSE](LICENSE)
*   How to report a flaw: [SECURITY.md](SECURITY.md)
*   The contribution terms, and how to add a check: [CONTRIBUTING.md](CONTRIBUTING.md)
*   The rules for every change: [AGENTS.md](AGENTS.md)
*   How to open the page: [docs/page.md](docs/page.md)
*   How an agent runs Seawall, with every command and the gateway socket protocol: [docs/agents.md](docs/agents.md)
*   The index of the documents, for agents: [llms.txt](llms.txt)