# Checklist: M0-A Cargo workspace, toolchain pin and license checks

Macro task: 01a283af-784c-7293-aa30-241140ecd135
Task id: test-2313
Branch: task/test-2313
Review baseline: 8a595125f07688ff5be6f54d076b535c6c247e6c
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Detailed Implementation Plan" (its "Dependencies" subsection) and "Target Files to Create/Modify", "1. Repository root (M0)". For the placeholder crate's name, "3. `crates/evidence/` (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Before you begin", "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions)

## Goal

Create the Rust workspace that later tasks add crates to. `scripts/check.sh` runs its fmt, clippy, test and deny steps on it and ends with a clean PASS.

## Checked on 2026-12-17

*   Newest stable Rust: 1.100.1 (`channel-rust-stable.toml` on static.rust-lang.org, dated 2026-11-27, rustc 1.100.1 of 2026-11-25).
*   Newest stable cargo-deny: 0.22.3 (GitHub release of 2026-12-03). It is the installed version.
*   A virtual workspace with no members fails every Cargo step: `cargo fmt` prints "Failed to find targets", and `cargo clippy`, `cargo test` and `cargo deny` stop with "The manifest is virtual, and the workspace has no members". So the workspace needs one member.
*   In a scratch copy, the files below passed `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` and `cargo deny check` ("advisories ok, bans ok, licenses ok, sources ok") with toolchain 1.100.1.

## Change targets

- [x] `Cargo.toml` (create): a virtual workspace, `members = ["crates/evidence"]`, `resolver = "3"`. `[workspace.package]` sets `edition = "2024"`, `license = "Apache-2.0"` and `rust-version = "1.100.1"`. No dependencies.
- [x] `crates/evidence/Cargo.toml` (create): the placeholder member. Package `evidence`, version `0.0.0`, `publish = false`, and edition, license and rust-version from the workspace. It takes the name of the first crate in the design's crate order, so the task that builds that crate fills it in instead of renaming it.
- [x] `crates/evidence/src/lib.rs` (create): one crate doc comment that says the crate is a placeholder for the evidence crate. No code and no tests.
- [x] `Cargo.lock` (create): from `cargo generate-lockfile`, committed. It lists only `evidence`.
- [x] `rust-toolchain.toml` (create): `channel = "1.100.1"`, `profile = "minimal"`, `components = ["rustfmt", "clippy"]`. An exact version, so that every machine builds with the same compiler (rule 20).
- [x] `deny.toml` (create): `[licenses]` allows `Apache-2.0` and `MIT` only, with `unused-allowed-license = "allow"` so that an allowed license with no crate yet is not reported. `[bans]` denies multiple versions. `[sources]` denies unknown registries and unknown git sources. `[advisories]` keeps the defaults. Later tasks that add crates add the licenses they need.
- [x] `LICENSE` (create): the Apache License 2.0 text, unchanged from apache.org.
- [x] [AGENTS.md](../../../AGENTS.md) "Before you begin" (modify): name the pinned toolchain, Rust 1.100.1, which rustup installs from `rust-toolchain.toml`. Add one sentence: a toolchain update changes both `rust-toolchain.toml` and `rust-version` in `Cargo.toml`. The text "once that file exists" goes.
- [x] Run `scripts/check.sh` on a clean tree. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` and `cargo deny check` each exit 0.
*   `rustup show active-toolchain` in the worktree names `1.100.1`.
*   `scripts/check_docs.py` passes for the changed Markdown.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   `README.md`, `SECURITY.md`, `CONTRIBUTING.md` and `.github/workflows/ci.yml` from design section "1. Repository root (M0)" are not in this Macro task's file list. Other tasks add them.
*   `scripts/check.sh` already runs the fmt, clippy, test and deny steps when `Cargo.toml` and `deny.toml` exist, so it does not change.
*   No crate dependency is added, so the "Dependencies" table of the design keeps "Set at M0".
*   cargo-deny is installed by hand ("Before you begin") and has no version pin in a file. The checked version is the newest release.

Spec review: required

## Code-review fixes

- [x] [1] [nit] [AGENTS.md](../../../AGENTS.md) "Before you begin": a toolchain update now changes `rust-toolchain.toml`, `rust-version` in `Cargo.toml` and the line that names the pinned toolchain. This closes the P3 in `followups.md`.

## Handoff

*   Step done: code-review fixes. Finding [1] fixed in AGENTS.md "Before you begin".
*   Last reviewed head: 044c36e0590585f2b53af139285d42dbf23cdeac.
*   Head: the commit "docs: code-review fixes of TEST-2313".
*   Next step: diff review round 2 (fix-diff, rule 16) on `git diff 044c36e0590585f2b53af139285d42dbf23cdeac`.
*   Files to read: this checklist, `code-review.md`, `diff-review.md`.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
