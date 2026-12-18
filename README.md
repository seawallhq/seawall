# Seawall

Seawall is a self-hosted tool for an organisation that has no security team but has a person who administers its Linux servers. It checks those servers from the inside for a small set of weaknesses that automated attackers use. It applies a reversible fix after a person approves it, and reverses the fix if a health check fails. It re-tests on a timer, and it writes every action to a record that anyone can verify without the tool. The first slice contains no AI: it calls no model and runs no attack agent.

## What the tool claims

The design sets five goals. Each goal makes one claim and has one limit.

| Goal | Claim | Limit |
| --- | --- | --- |
| G1 Check | The tool reports four kinds of weakness on each target. | Checks are made from inside the target. The tool does not test what is reachable from the internet. |
| G2 Fix and verify | A reversible fix is applied after approval, health-checked, reversed on failure, and re-tested on a timer. | Package upgrades are reported, not applied. A health check sees only what it tests. |
| G3 Record | Every intended action is written before it starts, and every result is one of a fixed set of states. | Edits are detectable only against a fingerprint the operator stored off the machine. |
| G4 Containment of the tool | A compromise of the tool's machine cannot run arbitrary commands on targets. | The attacker can still apply any step type to any target, which can deny service. A flaw in the helper removes this limit. |
| G5 Tested on the real path | Every milestone check runs through the same components a real target uses. | The range is built by the author. |

The design size is one operator and up to 20 targets per installation.

A closed finding means: a check that failed on this target now passes, at this time, with these recorded inputs. It does not mean the target is secure.

## What the tool does not claim

*   No AI, model call or attack agent in the first slice.
*   No testing from outside the organisation's network.
*   No login attempts with guessed or default passwords against a target.
*   No fix applied without approval.
*   No package upgrade applied by the tool.
*   No copies of real servers.
*   No web interface.
*   No managed service, console or hosting by the author.
*   No action on a target that is not in the scope file with a matching host key.

The first slice does not address the gap "nobody is on watch when an attacker arrives".

## State of the project

M2, Fix and verify, is complete, and with it the milestones of the first slice. The next slice is the check library: [docs/designs/check_library.md](docs/designs/check_library.md).

M0, Foundations, delivered these parts:

*   Setup: `seawall init` creates the installation identifier and the two SSH key pairs.
*   Scope checks: `seawall scope check` asks the gateway to check each target over SSH. The target must answer with its pinned host key and the checksum of the shipped helper.
*   The verifiable record: `seawall evidence verify` checks the chain of the record. `seawall evidence export` copies the record and checks the copy. `seawall evidence anchor` writes the last fingerprint to a file that you keep off the machine.
*   The helper's four modes on a target: `inspect`, `apply`, `confirm` and `reverse`.

M1, Checks, delivered these parts:

*   Checks: `seawall check` asks the gateway to run the four check files against each target and prints the state of each check. `seawall status` prints the latest state of each check and target from the record.
*   The M1 range test: `range/test-m1.sh` checks the M1 pass condition on the test range. It runs in CI on each change that touches a file outside the light paths. [AGENTS.md](AGENTS.md), "The integration check", names the light paths: any `*.md` file, `docs/` and `.claude/`. It passed on the owner's range.

M2, Fix and verify, delivered these parts:

*   Fixes: `seawall fix plan` plans the fix of one finding and prints the fix card. `seawall fix approve` applies the plan through the executor service `seawall-executord`, runs its health checks and reverses the step when one fails. `seawall fix reverse` restores the state from before the step. `seawall stop` makes the gateway refuse new plans and run no further step of a running plan, while the gateway keeps running. `seawall resume`, by an approver, lifts the stop.
*   Re-test and uninstall: `seawall retest` runs the checks behind closed findings and open human-only findings again. `seawall uninstall` removes the tool's own files from its machine.
*   The M2 range test: `range/test-m2.sh` checks the M2 pass condition on the test range. It runs in CI next to the M1 range test. The record of its CI run is in [docs/runs/m2/](docs/runs/m2/README.md). It passed on the owner's range.

The designs of the next slices are in `docs/designs/`, in the order they are built. The check library comes first: [docs/designs/check_library.md](docs/designs/check_library.md), with [docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md), [docs/designs/check_library_advisories.md](docs/designs/check_library_advisories.md) and [docs/designs/check_library_profiles.md](docs/designs/check_library_profiles.md). Domain assessment comes second ([docs/designs/domain_assessment.md](docs/designs/domain_assessment.md)), and models and local operation third ([docs/designs/models_local_operation.md](docs/designs/models_local_operation.md)).

[docs/install.md](docs/install.md) installs the command line and the gateway on the tool's machine. [helper/install.md](helper/install.md) installs the helper on each target.

## Links

*   The design of the first slice: [docs/designs/seawall.md](docs/designs/seawall.md)
*   The design of the check library, the next slice: [docs/designs/check_library.md](docs/designs/check_library.md)
*   Every check of the check library: [docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md)
*   The package advisories of the check library: [docs/designs/check_library_advisories.md](docs/designs/check_library_advisories.md)
*   The profiles, benchmark mappings and exceptions of the check library: [docs/designs/check_library_profiles.md](docs/designs/check_library_profiles.md)
*   The design of domain assessment, the slice after the check library: [docs/designs/domain_assessment.md](docs/designs/domain_assessment.md)
*   The design of models and local operation, the slice after domain assessment: [docs/designs/models_local_operation.md](docs/designs/models_local_operation.md)
*   The answers that close M0: [docs/m0-answers.md](docs/m0-answers.md)
*   The threat model, for the operator: [docs/threat-model.md](docs/threat-model.md)
*   The libraries and tools, with their versions: [docs/dependencies.md](docs/dependencies.md)
*   The Dagger and sccache pilot, with its recommendation: [docs/dagger-pilot.md](docs/dagger-pilot.md)
*   The license, Apache-2.0: [LICENSE](LICENSE)
*   How to report a flaw: [SECURITY.md](SECURITY.md)
*   The contribution terms: [CONTRIBUTING.md](CONTRIBUTING.md)
*   The rules for every change: [AGENTS.md](AGENTS.md)
*   How an agent runs Seawall, with every command and the gateway socket protocol: [docs/agents.md](docs/agents.md)
*   The index of the documents, for agents: [llms.txt](llms.txt)
