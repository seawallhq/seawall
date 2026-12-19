# Diff review: TEST-2359

## Round 1

Reviewed head: 1597c85073164e231fd4f0089909ff9b702c8a39

[✅ LGTM]

Reviewed head 1597c85073164e231fd4f0089909ff9b702c8a39 against the checklist, check_library.md ("The Rust helper", "CL0 Rust helper" Interfaces and task 5, "How the tasks are cut", "Threat model", "Testing") and the shell helper's `inspect`, `run_fact` and `fact_*` functions. I compared each fact rule by rule: the order of the checks, the refusal and `cannot` reasons, the exit-code branches (`getent` 2, `dpkg-query` 1, a signal, a missing program), the early `enabled` returns of `ssh_password_login`, the `[ -e ] || [ -L ]` skip of include matches, the `pending` merge and its byte order, and `account_expiry`. The port matches. The only differences are the ones that "Decisions" accepts.

Checks run in the worktree on the macOS build machine:
- `cargo test -p helper -p protocol --locked` passed.
- `cargo clippy -p helper --all-targets --locked --target x86_64-unknown-linux-musl -- -D warnings` reported no issue.
- `cargo fmt --all --check` and `scripts/check_docs.py` (0 problems) passed.
- `cargo deny check` passed (advisories, bans, licenses and sources ok), so `deny.toml` needs no change.
- `gitleaks dir crates/helper` found no leak (the fake `seawall-fixture-secret-0` in the `inspect.rs` tests is not flagged).

Versions (rule 20): `rustix` 1.1.6 (Cargo.lock) is the newest stable release on crates.io (published 2026-10-27). `sha2` 0.11.3 is the newest stable release (2026-11-30). HS1 does not apply yet, because `helper/SHA256SUMS` does not exist until task 7. The writing audit has a record for each of the four changed user-facing documents and each of the three skills.

[P3] crates/helper/src/main.rs:35-39 and crates/helper/README.md:17: when writing the value to stdout fails, the binary prints `seawall-helper: cannot write <fact>` and exits 1. Neither the shell helper nor the README names this line. The README describes only the refusal line and the `cannot read` line. Fix: add one sentence to the README paragraph on output lines saying that a failed write of the value prints `seawall-helper: cannot write <fact>` and exits 1.

[P3] crates/helper/src/fsops.rs:216-230: `matches` backtracks on every `*`, so the time grows exponentially with the number of `*` in one pattern component. Include patterns come from root-owned sshd configuration and names are short, so this has no practical effect today. Fix, if `glob` is reused for free patterns later (for example `glob_meta` in CL3): use the iterative star-backtrack form, which keeps only the last `*` position.

### Triage

*   [1] [P3] PROPOSE FIX. Confirmed: `main.rs` lines 35-39 print `seawall-helper: cannot write <fact>` and exit 1 when the write or flush of stdout fails, and `crates/helper/README.md` line 17 names only the refusal and `cannot read` lines. The round passed, so the README sentence is in `followups.md` (rule 5).
*   [2] [P3] PROPOSE FIX. Confirmed: `matches` in `crates/helper/src/fsops.rs` recurses over every split for each `*`. Include patterns come from root-owned sshd configuration, so this has no effect today. The iterative star-backtrack form is in `followups.md`.

Final verdict: LGTM
