# Diff review: TEST-2353

## Round 1

Reviewed head: 7b47ee3375a1542db8a5ec3d69f3549c44419677

[✅ LGTM]

Checked at 7b47ee3375a1542db8a5ec3d69f3549c44419677 against the merge base 52712fa. Method: I compared every item of `main.rs` and `fix.rs` at the baseline with the new layout, ignoring comments, whitespace, `use` lines, `pub(crate)` and module paths. Every function, constant, type and test turned up unchanged, with three exceptions, all rustfmt wrapping: `main` (the longer dispatch paths), `gateway_outcome` and `entries`. That matches the "Move check, as built" decision. `cargo fmt --check`, clippy with `-D warnings` and `cargo test -p cli --locked` pass, with 35 unit tests and 53 integration tests. `scripts/tests/test_packaging.sh`, `scripts/check_docs.py` and `scripts/check.sh` pass. `git diff 52712fa -- crates/cli/tests crates/cli/Cargo.toml Cargo.lock` is empty. No path to the removed `crates/cli/src/fix.rs` remains outside docs/tasks. Every module has a `//!` comment. Only `commands/fix.rs` (790 lines: 402 of code, 388 of tests) is over about 400 lines, and the checklist gives the reason.

[P2] crates/cli/src/commands/init.rs:1-2: the module comment says `init` creates "the key pair of the gateway". `init` creates two key pairs: the read key, owned by the gateway user, and the write key, owned by the executor user (see lines 44-45 and 84-91 of the same file, crates/cli/README.md "the key pairs", and the design's "the two SSH key pairs"). Fix: write "the two key pairs (the gateway's read key and the executor's write key)".

[P3] crates/cli/src/gateway.rs:1-3 and crates/cli/README.md:8: the gateway.rs comment says the module owns "the limits and timeouts of each request", and the README says it "holds the time and size limits of a request". gateway.rs holds only the `Limits` type and `WRITE_TIMEOUT`. Each command's read timeout, size limit and hint are in its own file under `src/commands/` (`SCOPE_CHECK_LIMITS`, `CHECK_LIMITS`, `FIX_*_LIMITS`, `CONTROL_LIMITS`). Fix: say that gateway.rs holds the write timeout and the `Limits` type, and that each command's limits are in its own file.

### Triage

*   [1] [P2] PROPOSE FIX: `crates/cli/src/commands/init.rs` lines 1-2 say "the key pair of the gateway", while the same file writes `read.pub` and `write.pub` (lines 44-45) and prints a read key and a write key (lines 84-91). The finding is right. The round passed and a change outside the records folder now needs a new round (rule 5), so the fix goes to `followups.md`.
*   [2] [P3] PROPOSE FIX: `crates/cli/src/gateway.rs` holds only `WRITE_TIMEOUT` (line 15) and the `Limits` type (line 18). `SCOPE_CHECK_LIMITS`, `CHECK_LIMITS`, `FIX_PLAN_LIMITS`, `FIX_APPROVE_LIMITS`, `FIX_REVERSE_LIMITS` and `CONTROL_LIMITS` are in the files under `crates/cli/src/commands/`. The module comment and `crates/cli/README.md` line 8 say more than that. The finding is right. The fix goes to `followups.md` for the same reason as [1].

Final verdict: LGTM
