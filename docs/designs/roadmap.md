# Seawall: roadmap

*   **Author:** Filipe Oliveira
*   **Date:** 2026-12-17

The product is a self-hosted, open-source tool that defends an organisation with no security team against automated and AI-driven attackers. It is built in slices. Each slice gets its own design document before it is built. Nothing below is designed yet.

The first slice is designed in [seawall.md](seawall.md). No later slice starts before the demand gate in that document passes.

## Slices

Each entry lists the questions that two review rounds said its design must answer.

*   **Checks from outside the network.** A probe that tests what the internet can reach. Must settle: how results are exchanged and how they are re-run after a fix.
*   **More fix types, and copies of real servers.** Package upgrades and configuration changes, tried first on a virtual-machine copy. Must settle: where copies get packages from. How a copy is provisioned. What a fix card says about differences between copy and target.
*   **Attack sandbox and benchmark.** Open AI attack agents run against the range and against copies, with a published before-and-after benchmark. Three agents is the target. Strix and PentAGI have permissive licenses. Must settle: the single outbound route to a model. How "exploited" is judged. The stated variance. A scenario built by someone other than the author. That the sandbox runs on a second machine before any live-target attack.
*   **Tripwires and containment.** Bait on targets and pre-approved, time-limited actions when it is touched. Must settle: what "source" means for each kind of bait. What a target needs for auditing and log forwarding. Transport. How a false alarm is undone.
*   **Web interface.** SolidJS, by the author's preference. Brings the database index over the record.
*   **Discovery and an external scanner.** Finding servers not yet in scope, and wider coverage through an existing scanner whose findings feed new check files. Must settle: which scanner and its license.
*   **Automatic low-risk fixes.** Reversible fixes from an allowlist, applied without approval, off by default.
*   **Diversion.** Routing an identified attacker to a decoy machine. Must first show the redirect is reliable.
*   **Shared fixes.** Verified check files published and pulled as signed data. Must settle who is allowed to sign and how a receiver decides to trust a signer.
*   **Models and local operation.** One hosted and one local model. Must settle how a model-drafted check file is limited to a draft for human review.
*   **Managed service and console.** See [managed_service.md](managed_service.md). Brings back plan signing and an ownership token, which the single-organisation slice does not need.
