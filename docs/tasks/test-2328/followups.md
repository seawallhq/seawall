# Follow-ups: TEST-2328

These P2 and P3 findings came from diff review round 1. None blocks the merge.

*   [P2] `docs/designs/seawall.md`, "Test range": the paragraph names "the owner's first node" and "The SSH range on the first node", but the design never defines either term. Add one clause without a host name or address, for example "the SSH range, range virtual machines on a node of the owner's that a local or builder run reaches over SSH".
*   [P2] `SECURITY.md` line 9: the interim path "Until the repository is public, a person with access tells the owner directly" names no channel. Drop the line once the repository is public and private vulnerability reporting is on, or name the channel.
*   [P3] `AGENTS.md` line 60: "The `integration` workflow runs them on a GitHub-hosted Linux runner too" is in the present tense for a workflow that does not exist yet. Write "When it exists, the `integration` workflow runs them ...".
