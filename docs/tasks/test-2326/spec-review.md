# Spec review: TEST-2326

## Round 1

[P1] Measurement runs, "One-crate edit": the three repeated edit runs apply the same one-line change each time, with a `git checkout` revert after each run. sccache keys on the content of the compiler inputs, and Dagger caches by content too, so the second and third edit runs find the edited state in the cache and measure a cache hit, not an edit. The median then hides the real edit time for setups 2, 3 (cache volumes, to a degree) and 4, while setup 1 (cargo, mtime-based) rebuilds each time. Fix: make each edit unique per repetition (for example a constant whose value is the run number, or a comment with a run counter, in `crates/evidence/src/lib.rs`), name the exact edit in the checklist, and after each revert do one untimed warm run, so that every timed edit run starts from the same warm state.

[P1] Dagger module, `docs` (and `shellcheck`): the plan passes "the `.git` directory" into the container so that `git ls-files` works. The task runs in a git worktree, where `.git` is a 67-byte gitlink file that points to an absolute path in the main clone, outside the uploaded directory. Inside the container that path does not exist, so `git ls-files` fails, and `scripts/check_docs.py` and the shellcheck file list of `scripts/check.sh` cannot be reproduced as written. Fix: pick one way in the checklist and state it: pass the file list from the host (for example `git ls-files ... ` run by the caller, or a Dagger `GitRepository`/host git source of the commit), or run the measurements from a fresh non-worktree clone and say so in the method. Add a test step: the module's `docs` and `shellcheck` checks list the same files as the local run, compared by a diff of the two lists.

[P1] Measurement runs, "Cold": the local cold run empties only `target` and the sccache directory. The cargo registry, the git index and the cargo-deny advisory database in the home folder stay warm, while a cold Dagger run fetches all of them (plus installs cargo-deny and shellcheck in the container). The headline cold numbers then favour the local setups for a reason that is not the tool under test. Fix: for the local cold runs set a temporary `CARGO_HOME` (seeded with nothing; the toolchain stays in rustup) so the registry and the advisory database download in both, or keep them warm in both by seeding the Dagger cache volume first; either way report the fetch time apart, as the checklist already does for the image pull and engine start.

[P2] Dagger warm runs: Dagger caches function results by their inputs, so a warm run with no change may return the cached result without running `cargo test` or the other checks again. The comparison should say, per setup, whether a warm run executed the checks or replayed a cached result, since a warm time near zero is then not comparable to a cargo no-op build that still runs the tests.

[P2] sccache setups 2 and 4: sccache does not cache crates that cargo builds incrementally, and the dev and test profiles build workspace members incrementally. The hit rate of the one workspace crate will then read as misses that are not sccache's fault. Fix: state `CARGO_INCREMENTAL=0` for the sccache runs (and say so in the method), or report the hit rate split between dependencies and the workspace crate. Also note how `clippy` interacts with `RUSTC_WRAPPER=sccache` (clippy-driver output is not cached for workspace members).

[P2] Rule 20 coverage in the module: the checklist names the rust image (digest), cargo-deny and shellcheck, but not the image for `python3` and `git`, the way sccache `v0.21.0` gets into the container, and, if the SDK falls back to Go, the Go version and the Dagger Go SDK in `go.mod`/`go.sum` and the `engineVersion` in `dagger.json`. Each is a direct pin under rule 20. List them in the change targets with "newest stable, by digest for images", so the diff review has a list to check.

[P2] Dagger module source upload: the host directory that the module loads should exclude `target/` and other build output (Dagger's ignore option on the directory argument). A stray `target/` in the worktree from a local run would otherwise be uploaded on every call and skew the Dagger times.

[P2] Telemetry and outside servers: the Dagger CLI reports to Dagger Cloud when logged in and sends anonymous telemetry by default. "Lessons from earlier repositories" keeps tests away from real servers. State that the runs are made logged out with telemetry off (`DO_NOT_TRACK=1`), and that the "rerun failed" answer for Dagger Cloud comes from its docs, not from a signed-in run.

[P2] "sccache in CI on the homelab store": the homelab repository is not read, so the variable names in the sealed login, the network policy and the runner set change are inferred from the sccache S3 docs and the owner's note. Tag those statements in the comparison as unverified against the homelab repository, and keep any secret value or key name from the sealed file out of the document.

[P3] Rerun one failed check: say where the throwaway clippy-breaking commit lives (a detached HEAD or a scratch branch, removed after the run), so it cannot end up on `task/test-2326`, and that `git status` is clean before the final `scripts/check.sh`.

### Triage

*   [1] [P1] PROPOSE FIX: each edit repetition is unique. The checklist now names the edit: a line `pub const PILOT_EDIT: u32 = <n>;` added at the end of `crates/evidence/src/lib.rs`, where `<n>` is a counter that no earlier run of the pilot used, in any setup. After each revert with `git checkout`, one untimed warm run brings every setup back to the same warm state before the next timed edit run.
*   [2] [P1] PROPOSE FIX: all measurement runs, local and Dagger, run from a fresh non-worktree clone in a temporary folder (`git clone` of the task branch), where `.git` is a directory. The module takes the clone's directory with `.git`, so `git ls-files` works in the container. The method in the comparison says so. A new test step compares the file lists: the module's `docs` and `shellcheck` checks print the files they check, and a `diff` against the same lists from a local run in the clone is empty.
*   [3] [P1] PROPOSE FIX: a local cold run sets a fresh, empty `CARGO_HOME` in a temporary folder (rustup's toolchains stay in `RUSTUP_HOME`), so the cargo registry, the git index and the cargo-deny advisory database download in the local runs as in Dagger. The fetch is timed apart (`cargo fetch --locked`, then `cargo deny fetch`), as the image pull and the engine start are for Dagger.
*   [4] [P2] PROPOSE FIX: trivial and clearly right, so it goes into the checklist instead of `followups.md`. The comparison says for each warm Dagger run whether the checks ran or Dagger returned a cached result, from the run's output.
*   [5] [P2] PROPOSE FIX: trivial and clearly right. The sccache runs (setups 2 and 4) set `CARGO_INCREMENTAL=0`, and the method says so. The comparison notes that sccache does not cache the clippy-driver output of workspace members.
*   [6] [P2] PROPOSE FIX: trivial and clearly right. The module change target now lists every direct pin with "newest stable, by digest for images": the rust image, the python and git image, cargo-deny, shellcheck, sccache `v0.21.0` in the container, `engineVersion` in `dagger.json`, and, if the SDK falls back to Go, the Go version and the Dagger Go SDK in `go.mod` and `go.sum`.
*   [7] [P2] PROPOSE FIX: trivial and clearly right. The module's source directory argument excludes `target/` and other build output with Dagger's ignore option.
*   [8] [P2] PROPOSE FIX: trivial and clearly right. The runs are made logged out of Dagger Cloud with `DO_NOT_TRACK=1`, and the "rerun failed" answer for Dagger Cloud comes from its docs, not from a signed-in run.
*   [9] [P2] PROPOSE FIX: trivial and clearly right. In the comparison, the section "sccache in CI on the homelab store" tags its statements about the variable names, the network policy and the runner set change as not checked against the homelab repository, and holds no secret value or key name from the sealed file.
*   [10] [P3] PROPOSE FIX: trivial and clearly right. The throwaway clippy-breaking commit lives on a detached HEAD in the temporary clone of finding 2, never on `task/test-2326`, and the clone is removed after the run. `git status` is clean before the final `scripts/check.sh`.

Final verdict: findings 3 P1, 6 P2, 1 P3

## Round 2

[✅ LGTM]

[P2] Measurement runs, setup 2 (sccache): the plan sets `CARGO_INCREMENTAL=0` only for the sccache runs, while setup 1 keeps cargo's default incremental build for the dev profile. The edit-run times then mix two effects: sccache, and the loss of incremental compilation for the edited `evidence` crate. Fix: also time setup 1's edit run with `CARGO_INCREMENTAL=0` (one extra row), or state in the comparison's method that the sccache rows build without incremental compilation and that this alone can slow the edit run.

[P2] Measurement runs, setup 2: "sccache does not cache the clippy-driver output of workspace members" is written as a fact but is untagged and unsourced. Fix: tag it [⚠️ UNVERIFIED] next to the research-note claims and settle it from the sccache docs or from the `sccache --show-stats` output of the clippy step (cache hits or non-cacheable calls), then write what the run shows.

[P3] Dagger module, `docs` check: the image "with `python3` and `git`" is not named, so its rule 20 check cannot be judged until the diff. Fix: name the image (for example the official `python` slim image plus `git` from its package manager, or an image that has both) and pin it by digest, as for the `rust` image.

[P3] Dagger module, Rust checks: the official `rust` image installs its toolchain with the minimal profile, and `rust-toolchain.toml` asks for `rustfmt` and `clippy`. If the module does not add them in its own cached step, rustup downloads them inside each check, and the warm and edit times include that download. Fix: add the components in a cached `withExec` before the check commands and say so in the method.

### Triage

*   [1] [P2] PROPOSE FIX: trivial and clearly right, so it goes into the checklist instead of `followups.md`. Setup 1 also times its edit run with `CARGO_INCREMENTAL=0`, as one extra row, and the method states that the sccache rows build without incremental compilation.
*   [2] [P2] PROPOSE FIX: trivial and clearly right. The clippy-driver statement is now tagged `[⚠️ UNVERIFIED]` in the checklist, and the run settles it from the `sccache --show-stats` output of the clippy step, checked against the sccache docs. The comparison writes what the run shows.
*   [3] [P3] PROPOSE FIX: trivial and clearly right. The `docs` check uses the official `python` slim image at its newest stable release, pinned by digest, with `git` added from its package manager in a cached step. The pin list names it.
*   [4] [P3] PROPOSE FIX: trivial and clearly right. The module adds `rustfmt` and `clippy` in a cached `withExec` step before the check commands, and the method says so.

Final verdict: LGTM
