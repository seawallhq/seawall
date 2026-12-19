# Diff review: TEST-2361

## Round 1

Reviewed head: 069437b1a6dd26431d95abbd1b58f775a3c9494a

[✅ LGTM]

[P2] crates/xtask/no-comment.ld:1-3, crates/xtask/src/main.rs:262-301 (wrapped_rustc_args), docs/designs/check_library.md:920 (HS1). Cargo does not track the contents of the linker script or the wrapper's metadata scheme. A change to either one leaves cargo's fingerprints the same, so a local `helper-build` reuses stale outputs from `target/<triple>/helper/`, and `--check` passes or writes sums that a clean build does not give. I reproduced this in a copy of the tree: I replaced the contents of no-comment.ld and ran `helper-build --target x86_64-unknown-linux-musl --check`. It printed "Finished in 0.12s" and passed with the old sum. After `rm -rf target/x86_64-unknown-linux-musl`, the same run relinked and failed. HS1 also leaves out `crates/xtask`, although its flags, linker script and wrapper now decide the helper's bytes. Fix: put the SHA-256 of no-comment.ld, and a version string for the metadata scheme, into the encoded flags. For example, copy the script to `target/xtask/no-comment-<hash>.ld` and point `-T` at that copy, so that a change reaches cargo's fingerprint. Add `crates/xtask` to the HS1 list in the design. Or, at the least, say in crates/xtask/README.md that a change to xtask's flags, linker script or wrapper needs a clean `target/<triple>` before `helper-build`. This can be a follow-up, because the `ci` check from task 8 builds from a clean target.

[P3] crates/xtask/src/main.rs:262-280. The replacement `-C metadata` key leaves out the features and `-C panic`. Two units of one crate for one target with the same name, version and crate type but different features or panic strategy would get the same StableCrateId. `cargo test --profile helper` with `panic = "abort"` is the case most likely to build such a pair. The recorded `helper-test` runs passed, so the risk is only latent. Fix: add the `--cfg feature=...` values and any `-C panic=` value to the key, or name the limit in the doc comment and in the README section "The fixed metadata".

[P3] crates/xtask/README.md, "helper-build": "When both lines match but the file holds more, --check prints ... not exactly the 2 lines of the build". The same message also covers a file whose two lines are swapped, a missing final newline, and CRLF line ends (check_sums, main.rs:384-389). Fix: say "When both lines are present but the file is not exactly those two lines in order".

[P3] docs/check-library-answers.md, A6 "The helper's bytes on each host": the list of crates leaves out `linux-raw-sys`, which the build also compiles. Eight with no build script plus libc, rustix and the four dependents give 14 crates, and the build compiles 15. Fix: put `linux-raw-sys` in the group it belongs to.

Checked: `sha2` 0.11.3 is the newest stable release on crates.io (2026-11-30) and is what Cargo.lock resolves. `cargo fmt --check`, `cargo clippy -p xtask --all-targets -- -D warnings` and `cargo test -p xtask` (15 passed) pass in a copy of the tree at another path. `helper-build --check` there gives the two sums of helper/SHA256SUMS, also with `CARGO_PROFILE_RELEASE_OPT_LEVEL` set and with an inner `RUSTC_WRAPPER` (`/usr/bin/env`) on a clean x86_64 target folder.

### Triage

The findings were checked against `crates/xtask/src/main.rs` (`wrapped_rustc_args` and the checks of `helper/SHA256SUMS`), `crates/xtask/no-comment.ld`, `crates/xtask/README.md` ("helper-build"), `docs/check-library-answers.md` A6 and HS1 in `docs/designs/check_library.md`. None is fixed in this round: the round passed, and a change outside the records folder after the reviewed head needs a new round (rule 5). All four go to `followups.md` (rule 13).

*   [1] [P2] PROPOSE FIX. Confirmed: the `-T` linker script and the metadata scheme of the wrapper are not in the flags that cargo fingerprints, so a change to either one reuses the outputs in `target/<triple>/helper/` until that folder is removed. HS1 lists `crates/protocol`, `crates/helper`, `Cargo.lock` and `rust-toolchain.toml`, not `crates/xtask`. The `ci` check builds from a clean target, so CI is not affected. Fix in a follow-up: put the SHA-256 of `no-comment.ld` and a version of the metadata scheme into the encoded flags, add `crates/xtask` to HS1, or at the least say in `crates/xtask/README.md` that such a change needs a clean `target/<triple>`.
*   [2] [P3] PROPOSE FIX. Confirmed: the key of the `-C metadata` value holds the package name, version, target, crate name, crate type and `--test`, and no features or `-C panic`. Fix in a follow-up: add them to the key, or name the limit in the doc comment and in the README section "The fixed metadata".
*   [3] [P3] PROPOSE FIX. Confirmed: line 48 of `crates/xtask/README.md` says "When both lines match but the file holds more", while the same message covers swapped lines, a missing final newline and CRLF line ends. Fix in a follow-up: say "When both lines are present but the file is not exactly those two lines in order".
*   [4] [P3] PROPOSE FIX. Confirmed: the list of crates in A6 of `docs/check-library-answers.md` leaves out `linux-raw-sys`. Fix in a follow-up: put `linux-raw-sys` in the group it belongs to.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: d9328f04223f40d636f565844fbb34ef377e8eb6

[✅ LGTM]

Scope: the fixes of code-review findings [1] to [5] (crates/xtask/src/main.rs, crates/xtask/README.md, HS1 in docs/designs/check_library.md, A6 in docs/check-library-answers.md), the new helper/SHA256SUMS and the records of the three hosts, at d9328f04.

Checked:
- [1] The `-T` flag names `target/xtask/no-comment-<hash>.ld`, with the hash over `SCHEME` and the script, so `CARGO_ENCODED_RUSTFLAGS` changes and cargo rebuilds. `SCHEME` is also in the metadata key. HS1 (docs/designs/check_library.md line 920) names `crates/xtask`.
- [2] The key now holds the sorted `feature=` cfgs, `--emit` and the sorted `-C` values minus `metadata`, `extra-filename`, `incremental`, `link-arg` and `link-args`. `-Cx` and `-C x` give the same key. The unit tests cover order, abort and unwind, and the excluded host-path values. `--check-cfg` stays out of the key, as it should.
- [3] A relative `CARGO_HOME` is joined onto the current folder, and the child gets the absolute path. There is a unit test.
- [4] `RUSTUP_TOOLCHAIN` and `CARGO` are removed, and `cargo` comes from `PATH`. Cargo does run `rustc -vV` through the wrapper. Reproduced: `RUSTC_WRAPPER=target/debug/xtask XTASK_INNER_RUSTC_WRAPPER= XTASK_TOOLCHAIN=9.9.9 cargo build -p protocol` fails with "xtask: rustc is 1.100.1, rust-toolchain.toml pins 9.9.9".
- [5] The root comes from the run-time `CARGO_MANIFEST_DIR`. A missing, empty or relative value is refused with exit 1. Wrapper mode returns before `Ctx::new`, so the `CARGO_MANIFEST_DIR` that cargo sets for each crate does not matter there.
- `cargo test --locked -p xtask`: 19 passed. `cargo run --locked -p xtask -- helper-build --check` on this macOS aarch64 worktree: exit 0 with `37d8f30b…f0e2` and `ddffacba…9b57`, the same as helper/SHA256SUMS and the A6 table. The records of the aarch64 container (two cargo homes, two copies) and of x86_64 run 50446440022 agree with the file. The `helper-test` record shows that the abort and unwind builds now get separate values.

[P2] crates/xtask/src/main.rs lines 311-326 and 474-495, crates/xtask/README.md line 106: cargo's rustc info cache can skip the toolchain check of [4]. Cargo caches the `rustc -vV` output in `<target>/.rustc_info.json`. The cache key covers the rustc, its rustup toolchain and the wrapper's path and mtime. It does not cover `XTASK_TOOLCHAIN`. Once a run with a matching release fills the cache, a later run with the same rustc and wrapper but another pinned channel does not call the wrapper's `-vV`, so nothing refuses the build. Reproduced: a build with `XTASK_TOOLCHAIN=1.100.1` and then one with `XTASK_TOOLCHAIN=9.9.9` in the same target folder: the second finished in 0.01s with exit 0. The same pair with `CARGO_CACHE_RUSTC_INFO=0` failed as it should. This is the README's own case: a `rustup override` set to the old pin, then a pin bump with no rebuild of xtask, would build with the old toolchain and `helper-build` would write its sums. The bypass is narrow, because the child no longer inherits `+<toolchain>`, and CI's `--check` would catch the wrong sums. So it does not block. Fix: add `("CARGO_CACHE_RUSTC_INFO", "0")` to `ChildEnv.set` in `child_env`, with the unit test, or run `rustc -vV` from the workspace root in `Ctx::new` and compare there. Then say so in README "The toolchain". Until then, the README sentence "A `rustup override` of the folder ... then stops the build too" claims more than the code does.

### Triage

The finding was checked against `child_env` and `Ctx::new` in `crates/xtask/src/main.rs` and the section "The toolchain" of `crates/xtask/README.md`. It is not fixed in this round: the round passed, and a change outside the records folder after the reviewed head needs a new round (rule 5). It goes to `followups.md` (rule 13).

*   [1] [P2] PROPOSE FIX. Confirmed: cargo caches the `rustc -vV` output in `<target>/.rustc_info.json`, and the cache key does not cover `XTASK_TOOLCHAIN`, so a run after a pin bump can skip the wrapper's toolchain check. CI's `--check` builds from a clean target and would catch wrong sums. Fix in a follow-up: set `CARGO_CACHE_RUSTC_INFO=0` in `child_env` with its unit test, or compare `rustc -vV` in `Ctx::new`, and correct the README sentence on `rustup override`.

Final verdict: LGTM
