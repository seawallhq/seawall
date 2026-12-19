# Code review: TEST-2361

The built-in `code-review` skill ran as `code-review medium 49`. It ran forked, in the background, and its agent returned the review text below. That text is saved verbatim. It held no local absolute path, so nothing in it is replaced.

```json
[
  {
    "file": "crates/xtask/src/main.rs",
    "line": 154,
    "summary": "After an edit to the linker script or to the metadata scheme, `helper-build --check` can pass with the old sum, and `helper-build` can write stale sums. Cargo fingerprints only the `-T<path>` text in `CARGO_ENCODED_RUSTFLAGS`, not the contents of `no-comment.ld` or the logic of `wrapped_rustc_args`. So an edit to either leaves the old outputs in `target/<triple>/helper/` in place. Fix: put the SHA-256 of `no-comment.ld` and a version string for the wrapper scheme into the encoded flags, for example by pointing `-T` at a hashed copy. Also add `crates/xtask` to HS1.",
    "failure_scenario": "A developer changes no-comment.ld and runs `cargo run -p xtask -- helper-build --check`. Cargo reports Finished in 0.1s, reuses the old binary and passes with the old sum. A clean build gives another sum, so CI and the developer's tree disagree. The PR's own diff review reproduced this.",
    "severity": "important"
  },
  {
    "file": "crates/xtask/src/main.rs",
    "line": 259,
    "summary": "Two units of one crate that differ only in features or in `-C panic` get the same `-C metadata`, and so the same StableCrateId and the same symbol names. The key in `wrapped_rustc_args` hashes only package name, version, target, crate name, crate type and `--test`. `cargo test --profile helper` has `panic = \"abort\"`, so it builds some dependencies twice: abort for the bin and unwind for the test harness. Fix: add every `--cfg feature=...` value and any `-C panic=` value to the key.",
    "failure_scenario": "During `helper-test`, sha2/rustix/protocol are built twice, with panic=abort and panic=unwind. Both rlibs carry an identical metadata hash. A later feature split, or a lookup through `-L dependency=`, can then load both and fail with E0464 or E0523, or link symbols that collide.",
    "severity": "important"
  },
  {
    "file": "crates/xtask/src/main.rs",
    "line": 134,
    "summary": "A relative `CARGO_HOME` is put into `--remap-path-prefix` as it is. Rustc sees absolute registry paths, so the remap never matches. The trigger is a relative `CARGO_HOME` such as `.cargo`, which CI caches often set. Cargo makes that path absolute against the current directory, but `cargo_home()` does not. Fix: when `CARGO_HOME` is relative, join it onto the current directory, as cargo's `home` crate does, before building the flag.",
    "failure_scenario": "With CARGO_HOME=.cargo, the registry source paths (`/abs/.cargo/registry/src/...`) are not remapped to `/cargo`. Panic location strings in the helper then hold the host path, so the SHA-256 differs from helper/SHA256SUMS and `--check` fails on that host only.",
    "severity": "important"
  },
  {
    "file": "crates/xtask/src/main.rs",
    "line": 178,
    "summary": "The child cargo inherits the caller's toolchain choice: `RUSTUP_TOOLCHAIN` and the `CARGO` of a `+toolchain` run. `xtask` neither removes these nor checks the toolchain, and the unit test keeps `RUSTUP_TOOLCHAIN` on purpose. So the helper can be built with a toolchain other than the one `rust-toolchain.toml` pins, and `helper-build` with no option writes those bytes into `helper/SHA256SUMS`. Fix: remove `RUSTUP_TOOLCHAIN`, or check that `rustc -V` matches the channel of `rust-toolchain.toml` and refuse when it does not.",
    "failure_scenario": "`cargo +nightly run -p xtask -- helper-build` builds the helper with nightly and overwrites helper/SHA256SUMS with nightly sums. CI with 1.100.1 then fails `--check`. Worse, a developer commits the wrong sums.",
    "severity": "important"
  },
  {
    "file": "crates/xtask/src/main.rs",
    "line": 123,
    "summary": "The workspace root is fixed when xtask is compiled, from `env!(\"CARGO_MANIFEST_DIR\")`. If the clone moves with its `target/`, and cargo does not rebuild xtask, the binary still points at the old folder. It then runs the child cargo there and remaps the wrong prefix. Fix: take the root at run time, from the `CARGO_MANIFEST_DIR` that `cargo run` sets or from `cargo locate-project --workspace`, keeping the no-symlink normalisation. At the least, check that the root holds the running binary's `target/`.",
    "failure_scenario": "Move or rename the clone folder (the target dir moves with it) and run `cargo run -p xtask -- helper-build`. If xtask is not rebuilt, it builds the helper in the old path, or fails with 'cannot start cargo'. If the old path still exists, it can write SHA256SUMS in the wrong clone.",
    "severity": "important"
  },
  {
    "file": "crates/xtask/README.md",
    "line": 48,
    "summary": "The README describes the `not exactly the 2 lines` error only as the case where the file holds extra lines. `check_sums` prints the same message for lines in swapped order, a missing final newline and CRLF line ends. So a user who gets the message looks for extra lines that are not there. Fix: say \"When both lines are present but the file is not exactly those two lines, in order, each ending in a newline\".",
    "failure_scenario": "A SHA256SUMS saved with CRLF line ends passes the per-line check and then fails with 'is not exactly the 2 lines of the build'. The README tells the user to look for extra lines, and the file has none.",
    "severity": "nit"
  }
]
```

## Triage

The findings are numbered [1] to [5] in the order of the output. Each was checked against `crates/xtask/src/main.rs` at the head of the pull request. No code changes in this step.

*   [1] important, line 154: fix. Confirmed. `encoded_rustflags` puts only the path `-T<workspace>/crates/xtask/no-comment.ld` into `CARGO_ENCODED_RUSTFLAGS`, and the key of `wrapped_rustc_args` holds no version of its own scheme. Cargo's fingerprint does not see a change to either one. Diff review round 1 reproduced this: after a changed `no-comment.ld`, `helper-build --check` printed "Finished in 0.12s" and passed with the old sum. This is the P2 of diff review round 1 in `followups.md`, raised here as important. Fix: put the SHA-256 of `no-comment.ld` and a version of the metadata scheme into the encoded flags (for example `-T` on a hashed copy under `target/`), and add `crates/xtask` to HS1 in `docs/designs/check_library.md`.

    Fix: commit `2e2b614` ("fix: code review findings of TEST-2361").

*   [2] important, line 259: contest. The key of `-C metadata` leaves out the features and `-C panic`, as the finding says. The finding's pair is the abort and unwind builds of one crate. That pair is built today and works. `crates/helper/tests/` holds integration tests (`binary.rs`, `dependencies.rs`, `refused_input.rs`), so `cargo test --profile helper` builds the `seawall-helper` bin with `panic = "abort"` and the test units with unwind, each over its own build of `helper`, `protocol`, `sha2` and `rustix`. The checklist's "## Test runs" records `helper-test --target aarch64-unknown-linux-musl` with exit 0 in 3 runs of 3 on that build. Cargo keeps its own `-C extra-filename`, which the wrapper does not change, so the two rlibs have different file names. Each `--extern` names its file, and no artifact links both copies. The failure needs "a later feature split", which this change does not make. The workspace resolver (`resolver = "3"`) unifies the features of a crate for one target. The fix also has a cost: a new key changes the metadata of the shipped bin, and so the bytes in `helper/SHA256SUMS`, which three hosts would have to check again. Diff review round 1 rated the same point P3, and it is in `followups.md` with the fix. This contested important finding needs the coordinator's decision: `Accepted by: coordinator` or marked to fix.

    Decision: fix (coordinator)

    Fix: commit `2e2b614` ("fix: code review findings of TEST-2361").

*   [3] important, line 134: fix. Confirmed. `cargo_home` returns `CARGO_HOME` as it is, and `encoded_rustflags` puts it into `--remap-path-prefix` unchanged. Cargo resolves a relative `CARGO_HOME` against the current directory, so rustc sees absolute registry paths that the remap does not match. Fix: join a relative `CARGO_HOME` onto the current directory before building the flag, with a unit test.

    Fix: commit `2e2b614` ("fix: code review findings of TEST-2361").

*   [4] important, line 178: fix. Confirmed. `is_removed` does not list `RUSTUP_TOOLCHAIN`, and the unit test `child_env` keeps it in the `kept` list (line 777). `Ctx::new` runs `CARGO` when set (line 462), which `cargo +<toolchain> run` sets to that toolchain's cargo. A run with another toolchain then builds the helper with it, and `helper-build` with no option writes its sums. Fix: run the child under the toolchain of `rust-toolchain.toml`. Either remove `RUSTUP_TOOLCHAIN` and run `cargo` from `PATH` (the rustup proxy), or check `rustc -V` against the pinned channel and refuse on a mismatch. Update the unit test and `crates/xtask/README.md`.

    Fix: commit `2e2b614` ("fix: code review findings of TEST-2361").

*   [5] important, line 123: fix. Confirmed with a test project in a temporary folder: a binary that prints `env!("CARGO_MANIFEST_DIR")` was built, its folder was moved with its `target/`, and `cargo run` in the new folder printed "Finished ... in 0.00s" with no rebuild and still printed the old folder. Fix: take the workspace root at run time from the `CARGO_MANIFEST_DIR` that `cargo run` sets, or from `cargo locate-project --workspace`, and keep the lexical normalization.

    Fix: commit `2e2b614` ("fix: code review findings of TEST-2361").

To fix: [1], [3], [4], [5]. Contested, for the coordinator to decide: [2].

Blocking issues: none
