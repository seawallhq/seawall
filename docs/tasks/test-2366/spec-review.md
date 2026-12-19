# Spec review: TEST-2366

## Round 1

[✅ LGTM]

[P2] "Decisions", `CONTRIBUTING.md` step (1), and HS2: the procedure tells the release task to change "the version line of `docs/install.md`", but `docs/install.md` at the baseline has no version line (it builds from a checkout and names no release). A release task that follows CONTRIBUTING.md then has nothing to change. Fix: say in the "Releases" section what that line is and that the first release task adds it (for example, a line that names the release tag to check out), or record the gap as a follow-up for the design's HS2 text. Also name where the "lines of the last release" come from, such as `git show <last tag>:helper/SHA256SUMS`, because by release time `helper/SHA256SUMS` on `main` already holds the new lines (HS1).

[P2] Documentation (rule 18, DOC1): AGENTS.md "Build and test" describes each workflow (`ci.yml`, `records.yml`, `integration.yml`) and stresses that the jobs have read-only tokens, and docs/designs/seawall.md "1. Repository root (M0)" lists the workflow files. Neither will mention the new workflow, the only one with `contents: write`. Fix: add one short paragraph on `release.yml` to AGENTS.md "Build and test" (trigger, the one write job, not a gate file of `scripts/merge.sh`, owner-accepted) and one bullet to the seawall.md list. If the builder keeps the scope to the task entry's files, list it as a follow-up instead.

[P2] "Unverified blind-spot risks", the [⏳ ACK] item: it says `helper-build --check` "already passes on `ubuntu-26.04` with this rustup pin in every `ci` run". `ci.yml` pins rustup 1.29.3, and the 1.29.4 pin is the one in `integration.yml`, whose heavy runs build only the amd64 helper through `range/up.sh`. Fix: correct the evidence: the `ci` job runs `helper-build --check` on `ubuntu-26.04` with rustup 1.29.3, and the toolchain comes from `rust-toolchain.toml` either way. Optionally, lower the first-run risk with a rehearsal: push a test tag to a fork of the repository, where the workflow publishes to the fork only, and record the run.

[P2] "Release" edge case: `gh release create` with assets creates a draft, uploads, then publishes. When an upload fails partway, a draft release is left behind, and a rerun of the job fails because the release already exists. Fix: say in CONTRIBUTING.md "Releases" that the owner deletes the leftover draft (`gh release delete <tag>`, keeping the tag) before a rerun.

[P3] "Rust": add a `timeout-minutes` to the job, as `integration.yml` does, so a stuck build cannot hold a runner with a write token for the default 6 hours.

### Triage

1.  [P2] The version line of `docs/install.md` and the source of the last release's lines. PROPOSE FIX. Verified: `docs/install.md` at cfe74a9 has no version line (no match for "version" or a tag). The checklist "Decisions", `CONTRIBUTING.md`, now says that the release task adds or updates one line in `docs/install.md` that names the release tag to check out, that the first release task adds it, and that the lines of the last release come from `git show <last tag>:helper/SHA256SUMS`. Applied to the checklist.
2.  [P2] AGENTS.md "Build and test" and docs/designs/seawall.md "1. Repository root (M0)" do not mention the new workflow. PROPOSE FIX. Verified: AGENTS.md lines 52 to 64 describe `ci.yml`, `records.yml` and `integration.yml`, and seawall.md lines 496 to 501 list the workflow files. Two targets are added to the checklist: one paragraph on `release.yml` in AGENTS.md "Build and test" (trigger, the one write job, not a gate file of `scripts/merge.sh`, owner-accepted) and one bullet in the seawall.md list. Both files are outside the writing audit of rule 18. Applied to the checklist.
3.  [P2] The evidence of the [⏳ ACK] item names the wrong rustup pin. PROPOSE FIX. Verified: `ci.yml` line 47 pins `RUSTUP_VERSION: 1.29.3`, and `integration.yml` line 44 pins 1.29.4. The item now says that the `ci` job runs `helper-build --check` on `ubuntu-26.04` with rustup 1.29.3, and that the toolchain comes from `rust-toolchain.toml` either way. Applied to the checklist. The optional rehearsal on a fork goes to followups.md.
4.  [P2] A failed upload can leave a draft release that blocks a rerun. PROPOSE FIX. The "Releases" section of `CONTRIBUTING.md` gets a step: before a rerun, the owner deletes the leftover draft with `gh release delete <tag>` and keeps the tag. Applied to the checklist.
5.  [P3] No `timeout-minutes` on the job. PROPOSE FIX. Trivial: the job gets `timeout-minutes: 60`, as `integration.yml` line 42 has. Applied to the checklist.

Final verdict: LGTM
