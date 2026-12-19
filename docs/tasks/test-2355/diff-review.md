# Diff review: TEST-2355

## Round 1

Reviewed head: 7b8ca8b3b372fa8cca1de637618e5eaf199624fe

[✅ LGTM]

Reviewed head 7b8ca8b3b372fa8cca1de637618e5eaf199624fe against merge base 572dee0b02255b64f5799dab60a32ae0f26428dc. Checks run by the reviewer:

- Start check: each of the five shas in docs/check-library-answers.md (lines 24-33) is an ancestor of origin/main, and `git show --stat` of each lists the path of its row (recover.rs and gateway main.rs in 5653113, crates/cli/src/fix.rs in 52712fa, the retest unit, timer and commands/uninstall.rs in 86cfa6c, range/test-m2.sh in 572dee0, range/test-m1.sh in e1616e6). crates/cli/src/commands/control.rs exists and holds `stop` and `resume`.
- A6 and A7 (runner): run 50412638081 exists, concluded success, head 8f93bdb on task/test-2355, created 2026-12-18T23:44Z. Its log matches the quoted output line for line: image version 20261214.36.1, rustc 1.100.1, both `file` lines, both SHA-256 sums, the QEMU package versions, `test the_binary_runs ... ok`, `trial x86_64` and `trial aarch64`. The deleted workflow pinned rustup 1.29.4 with the same checksum and actions/checkout at the same sha as .github/workflows/integration.yml, with `permissions: contents: read`.
- `git diff --stat 572dee0 -- .github/` is empty, and the diff touches only docs/check-library-answers.md and the records folder, so the change is light.
- `scripts/check_docs.py`: 0 problems. `scripts/check.sh` exits 0 at the reviewed head.
- The checklist "## Writing audit" has entries for better-writing, no-ai-slop and humanizer for the one changed document.
- HS1 and DOC1: no file of crates/protocol, crates/helper, Cargo.lock or rust-toolchain.toml changes. Deferring the AGENTS.md "Before you begin" A6 line to task 8 matches task 8's file list in the design.

[P3] docs/check-library-answers.md lines 56-60 (A6): the macOS trial has no run record that a reader can follow, unlike the runner trial. Fix (optional): add one line that says the trial crate was the same as the workflow's (Cargo.toml, rust-toolchain.toml, src/main.rs, tests/binary.rs), so the macOS commands can be repeated.

### Triage

*   [P3] docs/check-library-answers.md lines 56-60 (A6), no repeatable record of the macOS trial: PROPOSE FIX. The finding holds: the runner trial has a run that a reader can follow, and the macOS trial does not name its crate. The round passed, so this round changes nothing outside the records folder (rule 5). The fix is written to followups.md.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 63c46e7ef980712fc47792daf056376d791c0d6c

[✅ LGTM]

Reviewed head 63c46e7ef980712fc47792daf056376d791c0d6c, fixes since 7b8ca8b3b372fa8cca1de637618e5eaf199624fe only. Checks run:

- docs/check-library-answers.md line 117 (A7): the new wording says the last command started the binary directly, not through cargo, and that only cargo reads CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER. This fits the quoted block above it (`$ target/aarch64-unknown-linux-musl/release/trial` with no cargo wrapper) and the sentence before it, which says the step set the runner variable. No fact, command, path, version or link changed beyond the corrected reason. The finding of code-review.md is closed.
- Writing audit: the checklist "## Writing audit" has a new entry for the changed sentence with better-writing, no-ai-slop and humanizer.
- Finding 2 of the code review (the cause of the different SHA-256 sums in A6) and the round 1 [P3] are recorded in docs/tasks/test-2355/followups.md with a concrete fix. Both are nits/P3, so deferring them does not block.
- `git diff --stat 7b8ca8b HEAD` touches only docs/check-library-answers.md (one line) and the records folder, so the change stays light. `scripts/check_docs.py`: 238 files, 0 problems. The worktree is clean at the reviewed head.

### Triage

The round has no findings. Nothing to propose or contest, and nothing goes to followups.md.

Final verdict: LGTM
