# Dagger and sccache pilot

This page answers one question for the owner: does Dagger, or sccache, shorten the check loop of this repository? It gives the times of a cold run, a warm run and a run after a one-crate edit for four setups, says how one failed check is rerun alone, and ends with a recommendation.

`scripts/check.sh` stays the gate, with its result line. Nothing in the merge gate depends on Dagger or on sccache. The pilot adds a Dagger module and its workspace files only: `dagger.toml`, `dagger.lock` and `.dagger/modules/seawall-checks/`. No hook, script or workflow calls them.

## Recommendation

Adopt in part: sccache for CI on the homelab store, after one measurement there. Stop Dagger for now.

*   Dagger does not shorten the loop here. A one-crate edit takes 2.9 seconds through Dagger with cache volumes, 3.2 seconds with sccache and 7.1 seconds with no Rust cache, and 2.9 seconds with the same steps run locally. A cold run takes 39 to 61 seconds through Dagger, with the engine image pull, and 7.3 to 7.4 seconds locally.
*   The Rust steps are a small part of the loop. `scripts/check.sh` takes 76 to 122 seconds, and the steps that the module does not port (gitleaks, the runner stub test and the shell tests) take 67 of them. Rust compile time is not the bottleneck yet.
*   One failed check can already be rerun alone without Dagger: run the command of that step. Dagger does the same locally with `dagger check --check=<name>`. The rerun of failed checks in CI is a Dagger Cloud feature, and Dagger Cloud plans start at 20 dollars a month.
*   The Dagger engine runs as a privileged container, and the docs say nothing about KVM. The range tests of the design need hardware virtualization, so they cannot move into Dagger on what the docs say today.
*   Dagger 1.0 is a beta. In one day the pilot found two places where `v1.0.0-beta.32` did not do what its docs say (see "What the pilot found in the beta").
*   sccache gave nothing locally: the warm run took 2.5 seconds with it and without it, and the edit run 3.1 seconds with it against 2.9 seconds without. Its gain is a fresh `target` directory with a warm cache: 3.3 to 3.5 seconds against 6.3 to 6.8 seconds. That is the case of a CI runner pod that starts empty, so sccache belongs in CI.

The smallest next task: one manual GitHub Actions workflow (`workflow_dispatch`) on harnok's runner set that runs the Rust steps of `scripts/check.sh` twice with `RUSTC_WRAPPER=sccache` and the homelab store, and records both times and the `sccache --show-stats` output. It is outside the merge gate, like this pilot. When the owner accepts the stop for Dagger, the same task removes `.dagger/`, `dagger.toml` and `dagger.lock`.

Dagger is worth a second look when Rust compile time dominates the loop, or when CI needs one definition of the checks for several kinds of runner.

## Times

All times are wall-clock seconds from `/usr/bin/time -p`. A warm run and an edit run are the median of three runs. A cold run is shown for both of its runs.

A local cold run is reported as the fetch, then the run. A Dagger cold run is reported as the engine image pull, then the engine start with the module load (`dagger check -l`), then the run. The Dagger run also pulls the `rust` and `python` images inside the engine and downloads the tools.

| Setup | Cold run 1 | Cold run 2 | Warm | One-crate edit |
| --- | --- | --- | --- | --- |
| 1a. `scripts/check.sh`, all steps | 2.0 + 82.0 | 1.7 + 76.0 | 107.1 | 100.6 |
| 1b. The Rust, shellcheck and docs steps of 1a | 1.7 + 5.7 | 1.7 + 5.6 | 2.5 | 2.9 |
| 1c. 1b with `CARGO_INCREMENTAL=0` | not run | not run | not run | 3.0 |
| 2. 1b with sccache on a local disk cache | 11.4 + 6.4 | 2.1 + 7.4 | 2.5 | 3.1 |
| 3a. Dagger, no Rust cache | 34.7 + 5.0 + 21.0 | 21.7 + 4.3 + 21.0 | 1.1 | 7.1 |
| 3b. Dagger, cache volumes | 15.5 + 4.1 + 22.0 | 17.4 + 5.1 + 21.6 | 1.6 | 2.9 |
| 4. Dagger, sccache on a cache volume | 29.9 + 4.7 + 19.5 | 15.5 + 5.0 + 18.6 | 1.1 | 3.2 |

More rows that explain the table:

*   The steps of `scripts/check.sh` that the module does not port (gitleaks, the runner stub test and the shell tests) took 66.9 seconds, the median of 63.9, 66.9 and 67.0, on warm runs.
*   The warm runs of 1a spread from 81.6 to 121.7 seconds, and its edit runs from 88.5 to 104.6 seconds. The machine had a load average of 5.6 to 6.0 from other work during the runs, so a difference of a few seconds is noise.
*   An empty `target` directory with a warm sccache cache took 3.5 and 3.3 seconds for the steps of 1b. Without sccache, an empty `target` directory with a warm `CARGO_HOME` took 6.3 and 6.8 seconds.
*   Every Dagger warm run returned cached results. The output listed each check as done in 0.0 seconds, and no command ran in a container. The inputs had not changed, so the cached result is the right answer, but a Dagger warm run checks nothing again, while a local warm run still runs every step.
*   The Dagger edit times in the table come from the module after a fix that the code review found. In the first module, the `deny` check installed `git` with `apt-get` after the sources were mounted, so every crate edit ran `apt-get update` and the install again. That made `cargo deny check` the slowest check, 7.4 to 10.0 seconds, and the edit runs took 11.0 (3a), 8.6 (3b) and 9.0 (4) seconds. The module now installs `git` in the `rust` image before the sources, and the three edit rows were run again, three times each, under a load average of about 8. The cold and warm rows come from the first module. A cold run runs the install once in both modules, and a warm run returns cached results.
*   Dagger runs the six checks at the same time. In the edit runs after the fix, the slowest check was `test` with no Rust cache (5.1 to 5.9 seconds), `shellcheck` with cache volumes (1.5 to 1.9 seconds) and `test` with sccache (2.1 to 2.3 seconds). `cargo deny check` took 0.8 to 2.4 seconds. `shellcheck` and `docs` also ran again after a crate edit, because they read the whole repository, which `git ls-files` needs.
*   The edit run of setup 1c, with incremental compilation off, took 3.0 seconds against 2.9 seconds for 1b. With this workspace, the loss of incremental compilation does not change the edit time, so the sccache rows are not slower for that reason.

## sccache hit rates

| Run | Compile requests executed | Hits | Misses | Non-cacheable calls |
| --- | --- | --- | --- | --- |
| Setup 2, cold, empty cache | 32 | 0 | 32 | 19 |
| Setup 2, one-crate edit | 2 | 0 | 2 | 10 |
| Setup 2, empty `target`, warm cache | 32 | 32 | 0 | 15 |
| Setup 4, one-crate edit, the `clippy` check | 15 | 15 | 0 | 11 |
| Setup 4, one-crate edit, the `test` check | 16 | 15 | 1 | 10 |

The edit of each run is new content, so the edited crate is always a miss. In setup 2, the `target` directory already holds every other crate, so sccache has nothing to add. In setup 4 the container starts with no `target` directory, so the dependencies come from the sccache volume. Each check starts its own sccache server, so the module prints the statistics in the same command as the build.

sccache lists build scripts (`crate-type (bin)`), test harnesses and a few other calls as non-cacheable. The Rust page of the sccache docs lists the same limits: [sccache Rust docs](https://github.com/mozilla/sccache/blob/v0.21.0/docs/Rust.md).

The checklist asked whether sccache caches the clippy-driver output of workspace members. The two runs disagree, so the answer is "not reliably":

*   Locally, `cargo clippy` with a warm cache and an empty `target` directory made 16 hits and no miss. After an edit, the `evidence` library was 1 miss. After the edit was reverted, it was 1 hit. sccache cached the clippy-driver call of the workspace library there.
*   In the Dagger edit run, `clippy` made 15 hits, 0 misses and 11 non-cacheable calls. The reasons were 5 `crate-type (bin)`, 3 `multiple input files`, 2 `missing output_dir` and 1 other. The edited `evidence` crate was checked, and no miss was counted, so its clippy-driver call was not cached there.
*   The sccache docs say nothing about clippy.

## Rerunning one failed check

A throwaway commit on a detached `HEAD` in the temporary clone added a function that `clippy` refuses (`len_zero` and `useless_vec`). The commit was never on `task/test-2326` and was never pushed. The clone was removed after the runs.

| Run | Seconds | What it needs |
| --- | --- | --- |
| The steps of 1b, which stop at `clippy` | 1.2 | nothing |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` alone | 0.2 | the command of the step, from `scripts/check.sh` |
| `dagger check --env=volumes`, all six checks | 12.1 | nothing, and it reports every check, not the first failure only |
| `dagger check --env=volumes --check=clippy` | 1.6 | the check name, which `dagger check -l` lists |
| The same, a second time | 1.4 | the same, and it failed again |

Locally, both tools rerun one check without Dagger Cloud. In CI, `dagger cloud checks rerun` reruns the failed checks of a commit with `--failed`, which is its default. It works only for Cloud Checks, which run on Dagger Cloud engines for a repository connected to a Dagger Cloud organization. Sources: [dagger cloud checks rerun](https://docs.dagger.io/reference/cli), [Cloud Checks](https://docs.dagger.io/cloud-checks), [Dagger Cloud pricing](https://dagger.io/pricing).

## The research note, checked

The owner's research note made six claims. Each was checked against the Dagger docs for `v1.0.0-beta.32` on 2026-12-17, the docs site that `docs.dagger.io` serves for the 1.0 beta.

| Claim | Result | Source |
| --- | --- | --- |
| No Rust SDK for modules. Modules are written in Go, TypeScript, Python or Dang. | Partly true. No Rust SDK for modules. Modules can also be written in Java, PHP, Elixir and Ruby. A Rust client library, `dagger-sdk` on crates.io, calls the Dagger API from a Rust program, but it cannot define a module. | [SDKs](https://docs.dagger.io/reference/sdks), [Client libraries](https://docs.dagger.io/reference/client-libraries) |
| `dagger check` exists and runs the module's checks, and one check can be selected by name. | True. `--check=<name>` and DAG links select checks. `--uncommitted`, `--since` and `--changed` run only the checks that a change affects. The pilot did not measure those. | [Checking your code](https://docs.dagger.io/using/checking) |
| Cache volumes keep the cargo registry, the `target` directory and an sccache directory between runs. | True. The docs add that a volume can be empty on any run, so a pipeline must work without it. The pilot kept `CARGO_HOME`, `target` and the sccache directory on volumes. | [Dang SDK, cache volumes](https://docs.dagger.io/reference/sdks/dang) |
| "Rerun failed" is a paid Dagger Cloud feature. | True for CI: `dagger cloud checks rerun` works only on Cloud Checks, and Dagger Cloud plans start at 20 dollars a month. Locally, `dagger check --check=<name>` is free. | [Cloud Checks](https://docs.dagger.io/cloud-checks), [Dagger Cloud pricing](https://dagger.io/pricing) |
| The engine runs as a privileged container. | True. The self-hosting docs run it with `--privileged`, and a Kubernetes namespace must allow privileged pods. The engine container on this machine had `Privileged: true`. By default, a `withExec` can also ask for full root capabilities, which `engine.json` can refuse. | [Self-hosting](https://docs.dagger.io/self-hosting), [engine.json](https://docs.dagger.io/reference/config-files/engine-json) |
| KVM inside Dagger is undocumented. | True. The full docs, 149 pages in `llms-full.txt`, do not mention KVM, `/dev/kvm` or virtualization. | [Docs index](https://docs.dagger.io/llms.txt) |

## What the pilot found in the beta

*   Dagger 1.0 keeps the workspace in `dagger.toml`, not `dagger.json`. `dagger init` writes an empty `dagger.toml` only. An SDK is a module that `dagger module install dagger.io/sdk/dang` installs, and `dagger module init dang --name seawall-checks` puts the module in `.dagger/modules/seawall-checks/` with a `dagger-module.toml` that holds `engineVersion`. `dagger functions` is now `dagger api functions`.
*   Dang generates no files, so `.gitignore` needs no new entry.
*   A module setting of `env://SEAWALL_RUST_CACHE` failed for an enum argument with `invalid enum member`, although the `dagger.toml` docs list enums. The module uses environment overlays instead: `dagger check --env=volumes` or `--env=sccache`.
*   A Dang string in triple double quotes that held the shell text `${files[@]}` failed to load with `syntax error: unexpected '[@]'`, although the docs say that such a string is raw. The shell script in the module avoids that form.
*   cargo-deny 0.22.3 fetches the advisory database with the `git` command, which the `rust` slim image lacks. The module adds `git` in a cached step of the `rust` image, before the sources, so that an edit to a crate does not rerun it.
*   In the first version of the module, the cargo registry was on a cache volume and the rest of `CARGO_HOME` was not. Both cold runs of setup 3b then failed: `test` in one run and `clippy` in the other, each with exit code 101, while the checks ran at the same time. The module now keeps the whole `CARGO_HOME` on the volume, so cargo's package cache lock is shared, and the next two cold runs passed. The table holds only the runs after the fix.

## sccache in CI on the homelab store

This section describes what CI needs. None of it is checked against the homelab repository, which the pilot did not read or change. The section names no value and no key from `sccache-ci-sealed.yaml`.

Variables that harnok's runner set passes to a job, from the [sccache S3 docs](https://github.com/mozilla/sccache/blob/v0.21.0/docs/S3.md) (not checked against the homelab repository):

*   `RUSTC_WRAPPER=sccache`, with the sccache `v0.21.0` binary in the runner image, and `CARGO_INCREMENTAL=0`.
*   `SCCACHE_BUCKET`: the bucket of the `build-cache` namespace in RustFS.
*   `SCCACHE_ENDPOINT`: the S3 address of RustFS on the first node.
*   `SCCACHE_REGION=auto`. The docs allow `auto` when `SCCACHE_ENDPOINT` is set.
*   `SCCACHE_S3_USE_SSL`: `true` when the RustFS endpoint serves TLS.
*   Path-style addressing: leave `SCCACHE_S3_ENABLE_VIRTUAL_HOST_STYLE` unset. sccache uses path style for a custom endpoint unless that variable is `true`.
*   `SCCACHE_S3_KEY_PREFIX`: one prefix for this repository, so that other projects in the bucket do not share keys with it.
*   The credentials of the sealed CI login, given to sccache as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` from the Kubernetes secret, never written in a workflow file. The login needs `s3:GetObject` and `s3:PutObject` on the prefix and `s3:ListBucket` on the bucket. Without `s3:ListBucket`, a miss reads as an access error.
*   For a pull request from a fork, `SCCACHE_S3_RW_MODE=READ_ONLY` or no credentials.

The network policy (not checked against the homelab repository): when the namespace of the runner pods denies egress by default, a `NetworkPolicy` allows egress from the runner pods to RustFS on its S3 port, and to DNS. When RustFS runs on the host network of the first node, the rule names the node address with an `ipBlock`. Otherwise it selects the RustFS pods by namespace and label.

The runner set change (not checked against the homelab repository): the pod template of harnok's runner scale set gets the variables above. The credentials come from the secret that the sealed CI login unseals into, by `secretKeyRef`. The pods carry the label that the network policy selects.

The pilot measured none of this: the store is not reachable from the machine of the pilot. The next task measures the hit rate and the time of a second run in CI.

Dagger on harnok's runners needs more: an engine pod in a namespace that allows privileged pods, a volume for its state, and `DAGGER_ENGINE` set to that engine in each job. The range tests cannot run there until KVM inside Dagger is documented.

## Method

The machine: a MacBook Air (Mac16,12) with an Apple M4, 10 cores and 16 GB of memory, on macOS 27.2.1. Docker Desktop 29.10.2 runs the Dagger engine in its virtual machine, which has 10 CPUs and 7.75 GiB of memory.

The tools, installed outside the repository:

*   The Dagger CLI and engine `v1.0.0-beta.32`, from `dl.dagger.io`, with the checksum checked against the release's `checksums.txt`. This is the owner's exception to rule 20 of [AGENTS.md](../AGENTS.md): it is a beta, and the newest stable release on 2026-12-17 is `v0.21.12`.
*   sccache `v0.21.0`, from its GitHub release, with its SHA-256 checked.
*   rustc and cargo 1.100.1, cargo-deny 0.22.3, ShellCheck 0.12.0, gitleaks 8.30.1 and Python 3.15.3 on the host.

The direct pins in the module, each the newest stable release on 2026-12-17 except for the Dagger beta above:

| Pin | Version | Where |
| --- | --- | --- |
| `rust` image | `1.100.1-slim-trixie`, by digest | `.dagger/modules/seawall-checks/main.dang` |
| `python` image | `3.15.3-slim-trixie`, by digest | `.dagger/modules/seawall-checks/main.dang` |
| cargo-deny | 0.22.3, by SHA-256 of the release file | `.dagger/modules/seawall-checks/main.dang` |
| ShellCheck | 0.12.0, by SHA-256 of the release file | `.dagger/modules/seawall-checks/main.dang` |
| sccache | 0.21.0, by SHA-256 of the release file | `.dagger/modules/seawall-checks/main.dang` |
| Dang SDK | `dagger.io/sdk/dang` 1.0.1 | `dagger.toml` and `dagger.lock` |
| Engine | `engineVersion = "v1.0.0-beta.32"` | `.dagger/modules/seawall-checks/dagger-module.toml` |

The module has one check per step: `fmt`, `clippy`, `test` and `deny` in the `rust` image, and `shellcheck` and `docs` in the `python` image with `git` added. Each check runs the command of `scripts/check.sh`. The `rust` image installs its toolchain with the minimal profile, so a cached step adds `rustfmt` and `clippy` before any check runs, and no check downloads them. A second cached step adds `git` for `cargo deny`, also before the sources. The `rustCache` setting selects the Rust cache mode: `NONE`, `VOLUMES` (`CARGO_HOME` and `target` on cache volumes) or `SCCACHE` (`RUSTC_WRAPPER=sccache`, `CARGO_INCREMENTAL=0` and `SCCACHE_DIR` on a cache volume). `dagger.toml` ignores `target` directories, so no local build output is uploaded, and turns off the SDK's staleness check, so `dagger check` runs the six checks only.

How the runs were made:

*   Every run, local and Dagger, used a fresh clone of `task/test-2326` in a temporary folder, where `.git` is a directory. In a task worktree, `.git` is a file that points outside the worktree, and `git ls-files` fails in a container.
*   The local runs used a `CARGO_HOME`, a `target` directory and an sccache directory in temporary folders. rustup's toolchains stayed where they were.
*   Local cold: an empty `CARGO_HOME`, an empty `target` directory and an empty sccache directory. `cargo fetch --locked` and `cargo deny fetch` were timed first, as the fetch.
*   Dagger cold: the engine container, its state volume and the engine image were removed. Then `docker pull` of the engine image, `dagger check -l` and `dagger check` were timed apart.
*   Warm: the same run again with no change.
*   One-crate edit: the line `pub const PILOT_EDIT: u32 = <n>;` was added at the end of `crates/evidence/src/lib.rs`, the only crate of the workspace. `<n>` came from one counter for the whole pilot, so no run used a value twice and no cache held the edited state. After the run, `git checkout` reverted the edit, and one untimed warm run brought the setup back to the warm state before the next edit run.
*   The sccache rows build without incremental compilation (`CARGO_INCREMENTAL=0`), as sccache needs. Row 1c times the edit run of 1b in the same way, to separate the two effects.
*   The runs were made logged out of Dagger Cloud, with `DO_NOT_TRACK=1`.
*   File lists: the module's `docs-files` and `shellcheck-files` functions print the files that the `docs` and `shellcheck` checks read. A `diff` against the same lists from `git ls-files` in the clone was empty, with 50 files on both sides.
*   The local rows do not use the module. All Dagger rows come from the module at its last commit in this task.
*   The times come from one machine with other work running, so they are not reproducible to the second. The method above is enough to run them again.
