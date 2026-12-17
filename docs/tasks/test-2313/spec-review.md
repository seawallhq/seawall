# Spec review: TEST-2313

## Round 1

[✅ LGTM]

Checked on 2026-12-17: the static.rust-lang.org stable channel names rustc 1.100.1 (2026-11-25), and the newest cargo-deny GitHub release is 0.22.3 (2026-12-03). Both match the checklist. The planned toolchain pin meets AGENTS.md rule 20. `.gitignore` already ignores `/target/`, so a second `scripts/check.sh` run after a build still reports a clean sha.

[P3] Change target `Cargo.toml`: `rust-version = "1.100.1"` names the toolchain version a second time, next to `rust-toolchain.toml`. A later toolchain update has to change both files, or the two values drift apart. Fix: keep the duplicate, but add one sentence to the AGENTS.md "Before you begin" edit saying that a toolchain update changes both `rust-toolchain.toml` and `rust-version` in `Cargo.toml`. Alternatively, leave out `rust-version` until a crate is published.

### Triage

*   [1] [P3] PROPOSE FIX: `rust-version` in `Cargo.toml` repeats the version in `rust-toolchain.toml`. The fix is trivial and clearly right, so it goes into the checklist instead of `followups.md`: the AGENTS.md "Before you begin" change target now also says that a toolchain update changes both `rust-toolchain.toml` and `rust-version` in `Cargo.toml`. `rust-version` stays, so that Cargo names the minimum toolchain when someone builds without rustup.

Final verdict: LGTM
