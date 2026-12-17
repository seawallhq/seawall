# Checklist: M0-N Pilot: run the checks through Dagger 1.0 beta

Macro task: 01a283af-8455-7fc6-8061-2013565e10d9
Task id: test-2326
Branch: task/test-2326
Review baseline: 082b878d92f4730432f0af18a188c449019b3939
Design sections for the reviewers: none. The task names no section of [seawall.md](../../designs/seawall.md), and the pilot changes no design decision. The reviewers read [AGENTS.md](../../../AGENTS.md) "Build and test" for the gate that the pilot measures.
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (the steps of `scripts/check.sh` and its result line), rule 3 (Records), rule 8 (Merging, the gate files), rule 9 (Pushing, the pre-push hook), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (keep tests away from real servers)

## Goal

Measure whether Dagger shortens the check loop, and whether sccache does, inside and outside Dagger. Write the times, the answer on rerunning one failed check, and a recommendation (adopt, adopt in part, or stop) in a comparison in `docs/`. `scripts/check.sh` stays the gate, unchanged, with its result line. Nothing in the merge gate depends on Dagger or on sccache after this task.

## Dependency

M0-D (TEST-2316) merged to `main` as bf7a6c7. The branch starts at 082b878, the review baseline, which contains it.

## Owner decisions

*   2026-12-17: use Dagger 1.0 beta, the newest `v1.0.0-beta.*` tag on the day. On 2026-12-17 that is `v1.0.0-beta.32` (tagged 2026-12-09, and `dl.dagger.io` serves `dagger_v1.0.0-beta.32_darwin_arm64.tar.gz`). The newest stable release is `v0.21.12`. Rule 20 counts a beta as not stable, so this pin is an owner exception, and the comparison names it next to the pin. It is not held back below the newest release, so no "waits for" reason applies.
*   2026-12-17: also evaluate sccache, inside and outside Dagger. The newest sccache release on the day is `v0.21.0` (2026-12-04). The homelab store (RustFS S3, `build-cache` namespace) is not reachable from this Mac, so sccache is measured with its local disk cache, and the CI needs are described only. The homelab repository is not changed.

## Change targets

- [x] Verify the owner's research note against the current Dagger docs for `v1.0.0-beta.32` before building on it, and record each finding with its source URL in the comparison:
    *   Checked: no Rust SDK for modules. Module languages are Dang, Go, TypeScript, Python, Java, PHP, Elixir and Ruby. Rust has a client library only.
    *   Checked: true. `dagger check --check=<name>` selects one check.
    *   Checked: true. A volume can be empty on any run.
    *   Checked: true for CI (`dagger cloud checks rerun`, Cloud Checks only). Locally, selecting a check by name is free.
    *   Checked: true.
    *   Checked: true, the docs do not mention KVM. This matters for the later range tests, which need hardware virtualization.
    A claim the docs contradict is written as the docs say, and the plan below follows the docs.
- [x] Install the tools on the build machine, outside the repository: the `dagger` CLI `v1.0.0-beta.32` from `dl.dagger.io` (checksum checked against the release's `checksums.txt`), and sccache `v0.21.0` from its GitHub release. Docker 29.10.2 runs the engine. Record the versions, the machine (model, CPU, memory) and the Docker resources in the comparison.
- [x] Dagger module (create), at the location that `dagger init` of `v1.0.0-beta.32` gives (`dagger.json` at the repository root and the module source under `.dagger/`, unless the docs say otherwise). SDK: Dang when the `v1.0.0-beta.32` docs document it for modules, because it adds no package manifest or lockfile. Otherwise Go. The module has one function per check, each also exposed as a Dagger check, and runs the same commands as `scripts/check.sh`:
    *   `fmt`, `clippy`, `test`, `deny`: in the official `rust` image at the toolchain of `rust-toolchain.toml` (1.100.1), pinned by digest (rule 20), with `cargo-deny` at its newest release. The image installs its toolchain with the minimal profile, so the module adds `rustfmt` and `clippy` in a cached `withExec` step before the check commands, and the method says so, so that no check downloads them.
    *   `shellcheck`: the same file list as `scripts/check.sh` (`*.sh`, `.githooks/*`, `helper/seawall-helper`), shellcheck at its newest release.
    *   `docs`: `python3 scripts/check_docs.py` in the official `python` slim image at its newest stable release, pinned by digest (rule 20), with `git` added from its package manager in a cached step. The script lists files with `git ls-files`. In a task worktree `.git` is a file that points outside the worktree, so the measurement runs use a fresh non-worktree clone (see "Measurement runs"), and the module takes that clone's directory with its `.git` directory.
    *   One option selects the Rust cache mode: none, Dagger cache volumes (cargo registry and `target`), or sccache with `RUSTC_WRAPPER=sccache`, `CARGO_INCREMENTAL=0` and `SCCACHE_DIR` on a cache volume.
    *   The source directory argument excludes `target/` and other build output with Dagger's ignore option, so no local build output is uploaded.
    *   The `docs` and `shellcheck` checks print the files they check, for the file-list test below.
    *   Direct pins (rule 20), each at its newest stable release on the day, images by digest: the rust image, the `python` slim image, cargo-deny, shellcheck, sccache `v0.21.0` in the container, `engineVersion` in `dagger.json`, and, if the SDK falls back to Go, the Go version and the Dagger Go SDK in `go.mod` and `go.sum`. The Dagger `v1.0.0-beta.32` pin is the owner exception above.
    *   gitleaks, the runner stub test and the shell tests are out of the module (task scope). The comparison times them apart, so the subset is compared like for like.
    *   Generated SDK files are ignored in `.gitignore` when `dagger init` does not commit them, so that `scripts/check_docs.py`, gitleaks and shellcheck see no generated files.
- [x] Measurement runs. Each of the four setups for a cold run, a warm run and a run after a one-crate edit. All runs, local and Dagger, start from a fresh non-worktree clone of `task/test-2326` (`git clone` into a temporary folder), where `.git` is a directory. The comparison's method says so. The runs are made logged out of Dagger Cloud with `DO_NOT_TRACK=1`.
    1.  `scripts/check.sh` as it is, and the same Rust, shellcheck and docs steps alone.
    2.  The same steps with sccache: `RUSTC_WRAPPER=sccache`, `CARGO_INCREMENTAL=0`, local disk cache in a temporary `SCCACHE_DIR`, `sccache --show-stats` after each run for the hit rate. Checked: sccache does not cache the clippy-driver output of workspace members reliably. It cached it in the local run and not in the Dagger run. The run settles it from the `sccache --show-stats` output of the clippy step (cache hits or non-cacheable calls), checked against the sccache docs, and the comparison writes what the run shows. The method states that the sccache rows build without incremental compilation, and setup 1 also times its edit run with `CARGO_INCREMENTAL=0`, as one extra row, so that the edit times separate sccache from the loss of incremental compilation.
    3.  Through Dagger with no Rust cache, then with Dagger cache volumes.
    4.  Through Dagger with sccache on a cache volume.
    *   Cold: `cargo clean`, an empty sccache directory, and for the local setups a fresh, empty `CARGO_HOME` in a temporary folder (rustup's toolchains stay in `RUSTUP_HOME`), so the cargo registry, the git index and the cargo-deny advisory database download as in Dagger. The fetch (`cargo fetch --locked`, then `cargo deny fetch`) is timed and reported apart. For Dagger, a stopped and removed engine container with its state volume, so the image pull and engine start are in the time and reported apart.
    *   Warm: the same run again with no change. For each Dagger warm run, the comparison says from the run's output whether the checks ran or Dagger returned a cached result.
    *   One-crate edit: the line `pub const PILOT_EDIT: u32 = <n>;` added at the end of `crates/evidence/src/lib.rs` (the workspace has only that crate), where `<n>` is a counter that no earlier run of the pilot used in any setup, so no cache holds the edited state. After the run, the edit is reverted with `git checkout`, and one untimed warm run brings the setup back to the same warm state before the next timed edit run.
    *   Each warm and edit run three times, median reported. Each cold run twice, both reported. Wall time with `/usr/bin/time -p`. The `target` directory and the caches live in temporary folders or Dagger volumes, never in a committed path.
    *   Rerun one failed check: break one check on purpose in a throwaway commit on a detached HEAD in the temporary clone, never on `task/test-2326` and never pushed (a `clippy` warning), run all checks, then rerun only `clippy` locally and through Dagger, and record what each needs (a selected check name, Dagger Cloud or not) and its time. The clone is removed after the runs. The "rerun failed" answer for Dagger Cloud comes from its docs, not from a signed-in run.
    *   File lists: the files that the module's `docs` and `shellcheck` checks print are compared by `diff` with the lists of a local run in the clone, and the diff is empty.
- [x] `docs/dagger-pilot.md` (create): the comparison. It holds the tool versions and the machine, the method above, one table of times (setup × cold, warm, edit), the sccache hit rates, the rerun-one-check answer with what it needs, the verified research-note findings with sources, and the recommendation (adopt, adopt in part, or stop) with the reason and the combination to adopt. It names the smallest next task. A section "sccache in CI on the homelab store" describes, without changing the homelab repository: the `SCCACHE_*` variables and `RUSTC_WRAPPER` that harnok's runner sets pass to jobs (from the sccache S3 docs: bucket, endpoint, region, path style, key prefix, the credentials from the sealed CI login), the network policy that lets the runner pods reach RustFS on the first node, and the runner set change. These statements are tagged as not checked against the homelab repository, and the document holds no secret value or key name from the sealed file. It states that nothing in the merge gate depends on Dagger or sccache.
- [x] `README.md`: add the comparison to the list of documents next to the design and roadmap links (rule 18).
- [x] Gate unchanged: `git diff 082b878 -- scripts/check.sh scripts/merge.sh scripts/rebase-clean.sh .githooks scripts/lib .github` is empty, and `AGENTS.md` "Build and test" stays as it is.
- [x] Checks: `scripts/check_docs.py`, shellcheck on any shell file the task adds, `dagger functions` loads the module, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Build notes

*   Dagger `v1.0.0-beta.32` keeps the workspace in `dagger.toml`, so the module is at `.dagger/modules/seawall-checks/` with `dagger-module.toml`, and `dagger.lock` pins the Dang SDK. `dagger functions` is `dagger api functions` in 1.0, and it lists the module's functions.
*   The Rust cache mode is selected with `dagger check --env=volumes` or `--env=sccache`, because an `env://` setting failed for an enum argument.
*   The module adds the functions `docs-files` and `shellcheck-files` for the file-list test, because a warm `dagger check` returns cached results and prints no file list.

## Deferred empirical tests

*   [⏳ ACK] sccache against the homelab RustFS store. It is not reachable from this Mac, so the S3 hit rate and the network latency are not measured. The comparison says so, and the smallest next task measures them in CI.
*   [⏳ ACK] Dagger on harnok's runners (privileged engine, KVM for the range tests). Not measured here. The comparison lists what the runner set needs.

## Pre-review exclusions

*   `scripts/check.sh`, the pre-push hook, `scripts/merge.sh` and the gate files are not changed. Wiring Dagger or sccache into the gate or CI is a later task.
*   gitleaks, the runner stub test and the shell tests are not ported to the module (the task's file list names the Rust, shellcheck and docs checks).
*   The homelab repository and its sealed secrets are not read or changed. The comparison describes the change only.
*   Timing numbers come from one machine and are not reproducible to the second. The comparison gives the method so that they can be rerun.
*   No `docs/designs/seawall.md` section changes: the pilot changes no design decision. If the recommendation is to adopt, the next task updates "Build and test" and the design.

Spec review: required

## Handoff

*   Step done: code-review fixes (findings 1, 2 and 4 of `code-review.md`).
*   Head: the commit "docs: code-review fixes of TEST-2326". Last reviewed head: 9b1da27159a847df0f5a010267c51299de0c3ae1.
*   Next step: the fix-diff review round of rule 16, on `git diff 9b1da27159a847df0f5a010267c51299de0c3ae1`.
*   Files to read: egm_lite_checklist.md ("Code-review fixes"), code-review.md, diff-review.md.

## Code-review fixes

*   Finding 1: `main.dang` installs `git` in `rustToolchain`, before the sources are mounted, and `deny` no longer runs `apt-get`. An edit to a crate no longer reruns the install.
*   Finding 2: the Dagger edit rows (3a, 3b, 4) were run again with the fixed module, three times each: 7.1, 2.9 and 3.2 seconds (medians), against 11.0, 8.6 and 9.0 before. `docs/dagger-pilot.md` has the new rows, the per-check times, the old figures with their cause, and a Recommendation bullet that no longer says Dagger makes the loop slower. The recommendation (stop Dagger for now) stands: Dagger matches the local edit time at best and is slower cold.
*   Finding 4: `shellcheckScript` prints the list and runs `shellcheck` only when the list is not empty, as `scripts/check.sh` does. This also closes follow-up 1 of diff review round 1.
*   `dagger check -l` loads the fixed module in a fresh clone, and all edit runs passed.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
