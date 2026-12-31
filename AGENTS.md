# AGENTS.md

These rules apply to every agent and every person who changes this repository. The specs of the tool are in `docs/designs/`. [docs/designs/seawall.md](docs/designs/seawall.md) describes the tool as a whole: the gateway, the helper, signed plans, the record and the test range. [docs/designs/check_library.md](docs/designs/check_library.md) describes the check library, with its catalogue ([docs/designs/check_library_catalogue.md](docs/designs/check_library_catalogue.md)), advisories ([docs/designs/check_library_advisories.md](docs/designs/check_library_advisories.md)) and profiles ([docs/designs/check_library_profiles.md](docs/designs/check_library_profiles.md)). [docs/designs/domain_assessment.md](docs/designs/domain_assessment.md) describes domain assessment, and [docs/designs/models_local_operation.md](docs/designs/models_local_operation.md) describes models and local operation. [docs/designs/copies.md](docs/designs/copies.md) describes copies of servers for trying a fix first.

Two roles appear in the rules:

*   The coordinator is the agent that runs the `/task` skill.
*   The owner is the person who owns this repository and decides escalated findings.

## Before you begin

*   Install rustup. It installs the Rust toolchain that `rust-toolchain.toml` pins, Rust 1.100.1, with its two targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, which the static helper is built for. A toolchain update changes `rust-toolchain.toml`, `rust-version` in `Cargo.toml`, `RUST_IMAGE` in `range/domain/pins.env` and this line.
*   The helper build is reproducible on macOS as on Linux ([crates/xtask/README.md](crates/xtask/README.md)). So the `helper-build` step of `scripts/check.sh` runs the same on both, and the check `helper-compare` of `ci.yml` compares the bytes of the two. On macOS, rustup installs the two musl targets with `rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl` when the toolchain file has not added them yet.
*   To run the aarch64 tests of the helper on a Linux `x86_64` host, install `qemu-user` and `qemu-user-binfmt`. Then `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` starts the aarch64 test binaries through the binfmt entry `qemu-aarch64`.
*   Install cargo-deny, jq, gitleaks, shellcheck, `openssl`, `python3` (Python 3.11 or later), Node.js (`node`), Google Chrome and the GitHub CLI (`gh`). OpenSSL 3 or later and the LibreSSL of macOS both work as `openssl`. The tests of the domain range make their certificates with it, and fail without it. Sign in to `gh`. Node runs two scripts of the global task skill: its configuration check, `check-config.mjs`, on `.agents/task.json`, and its record script, `records.mjs`, which `scripts/merge.sh` and `scripts/rebase-clean.sh` start for a task with private records (rule 3). With its `npm`, it builds the page of [web/](web/README.md). The pinned version is 26.15.1, which `ci.yml` installs, and the lowest version that the step `web` takes is 22.12.0. An older one fails the tool check of `scripts/check.sh`.
*   Install the TLA+ model checker everystate at its pinned version with `cargo install --locked everystate --version 0.4.14`, and put the folder of its binary, `~/.cargo/bin` by default, on `PATH`. It checks the models of [specs/](specs/README.md). [docs/dependencies.md](docs/dependencies.md) gives the pin.
*   Install zig 0.17.1 from its [download page](https://ziglang.org/download/). Its `zig cc` compiles the C code of the command line in the step `cli-check` ([docs/reproducible-builds.md](docs/reproducible-builds.md)). When the first `zig` on `PATH` is another version, set `SEAWALL_ZIG` to the path of zig 0.17.1, also for a push, because the pre-push hook runs `scripts/check.sh`, which checks the version first.

In a new clone or worktree, run `cargo run --locked -p xtask -- helper-build` once before you build or test the workspace. It writes `helper/SHA256SUMS`, which Git ignores and the gateway embeds. Without it, the build of the gateway fails and names the command.

Run `scripts/setup-hooks.sh` once per clone. It sets `core.hooksPath` to `.githooks` for the clone and all its worktrees.

When you push over SSH, also set SSH keepalives once per clone:

```sh
git config --local core.sshCommand "ssh -o ServerAliveInterval=20 -o ServerAliveCountMax=30"
```

The pre-push hook runs `scripts/check.sh` while the SSH connection to GitHub stays idle, and GitHub drops an idle SSH connection after about 5 minutes. The worktrees share the setting with their clone. It does not change `core.hooksPath` (rule 9).

## Build and test

Run all checks with `scripts/check.sh`. Before the first step, it checks the tools that the steps need, except rustfmt, clippy and the two musl targets. When one of these is missing, the step that needs it fails. Any other missing tool, or one of the wrong version, ends the run with `check.sh: FAIL tools`, and the output names each such tool with the version that it needs. The script enforces a version only for these tools, and any version of the others passes:

*   python3: 3.11 or later
*   cargo and rustc: the version of `rust-toolchain.toml`
*   everystate: 0.4.14
*   zig, from `SEAWALL_ZIG` or else from `PATH`: the version of `crates/xtask/src/cli.rs`
*   node: the lowest version of `engines` in `web/package.json`

Then it runs these steps in order and stops at the first step that fails. On a pull request and in the merge queue, CI divides the steps over parallel jobs ("The parts of a run" below). A run on a laptop leaves out the steps and the Rust tests that the change cannot affect. So does a run on a pull request, unless the workflow `integration` runs every part of the range for the change. "What a run leaves out" below has the rules:

1.  helper-sums-untracked: fails when Git tracks `helper/SHA256SUMS` or `helper/SHA256SUMS.inputs`, which `helper-build` generates
2.  gitleaks: `gitleaks git --log-opts=HEAD` on the history of the checked-out `HEAD` once a commit exists, and `gitleaks dir` on the working tree. The step does not scan the other branches of the clone, which the task worktrees share. `.gitleaks.toml` keeps the default rules and leaves out the Cargo build folder `target/`, whose built metadata copies the test keys in the docs of crates such as `ssh-key`. Its other allowlists leave out findings that hold no secret, matched by path and text and never by commit, so that they still hold after a rebase. `scripts/tests/test_check_gitleaks.sh` checks these cases in temporary repositories: a finding on another branch, a finding in the history of `HEAD`, a real key next to a fake fixture secret, a fake fixture secret under `crates/protocol/tests/fixtures/`, a real `-u` value whose rule match takes in a fake fixture secret, and the same fake secret elsewhere. It also checks a host-key fingerprint `host-key SHA256:<43 chars>` in a record export `docs/runs/<name>/evidence-<6 digits>.jsonl`, the same line with a generic key on another field, the same line outside `docs/runs/`, and the same line in another file under `docs/runs/<name>/`
3.  docs: `scripts/check_docs.py`, which checks links and wording in every Markdown file of the repository, and one sentence per line in the files that rule 18 names. It also fails on a local absolute path in any Markdown file. Only a fenced code block whose opening info string has `example` as a separate word, such as `text example`, can hold one. Review records live in the round folder of the task, outside the repository (rule 3), so `scripts/merge.sh` checks the verdict rule of rule 4 on the round records
4.  fmt: `cargo fmt --all --check`, when `Cargo.toml` exists
5.  helper-build: `cargo run --locked -p xtask -- helper-build`, when `Cargo.toml` exists. It builds the static helper of `crates/helper` for both musl targets and writes `helper/SHA256SUMS`, which the next steps compile in
6.  clippy: `cargo clippy --workspace --all-targets --locked -- -D warnings`, when `Cargo.toml` exists
7.  test: `cargo test --workspace --locked`, when `Cargo.toml` exists. It also runs the readers of server text on generated input with a fixed seed ([CONTRIBUTING.md](CONTRIBUTING.md), "Add a reader"). Cargo starts each test binary through `xtask test-run` ([crates/xtask/README.md](crates/xtask/README.md)), which records each test for the length of the run. A second run of a recorded test fails the step that runs it. The function `cargo` of `scripts/check.sh` sets this runner for every `cargo test` of the script. It does not see `command cargo test`, or a `cargo test` in a script that `scripts/check.sh` starts, so write neither. `scripts/tests/test_check_twice.sh` checks the connection. The test `runner_only` fails when a step of the helper starts a program or writes a file outside the runner, `crates/helper/src/runner.rs`
8.  deny: `cargo deny check`, when `deny.toml` exists
9.  shellcheck on every shell script and the hooks in `.githooks/`, in four groups at the same time. Each group also gets every file that another file reads with `.`, so the findings are those of one call. `scripts/tests/test_check_parallel.sh` checks that, and that a group whose shellcheck is killed fails the step
10. specs: `everystate test specs/suite.json`, which checks every TLA+ model of [specs/](specs/README.md): each main config must pass and each seeded config must end in the violation that it expects. It runs beside the shell tests, at a lower priority. A tree without `specs/suite.json`, such as the temporary repository of a shell test, runs no `specs` step
11. The shell tests in `scripts/tests/`, four at a time, so a test shares no file, port or fixed path with another one. The tests of the list `slow_tests` in `scripts/check.sh` start first, the longest first. A line such as `check.sh: 21 s, exit 0: scripts/tests/test_drift.sh` shows the time of each test when it ends, and the output of the tests follows in the order of the names. After a failure of a test or of the specs, no other test starts. A test with the comment line `# check.sh runs this test when one of these changes: <paths>` runs only when one of its paths changed, as "What runs less often" below says
12. test-faults: `cargo clippy --locked --all-targets -p gateway --features gateway/test-faults -- -D warnings`, then `cargo test --locked` with the same package and feature, when `Cargo.toml` exists. It runs only the tests that the step `test` did not run. The Cargo feature `test-faults` turns on the test-only switches of the gateway ([crates/gateway/README.md](crates/gateway/README.md), "The feature `test-faults`")
13. cli-check: `cargo run --locked -p xtask -- cli-check --target x86_64-unknown-linux-musl --release v0.0.0`, when `Cargo.toml` exists. It builds the command line for Linux amd64 in two folders with different paths and fails when the two programs differ or hold a path of the machine. On a Linux amd64 host, it also checks that the program prints the release name.
14. test-ranges: `cargo clippy --locked --all-targets -p domain -p https -p lookup -p gateway -p cli -p range-stubs --features domain/test-ranges,https/test-ranges,lookup/test-ranges,gateway/test-ranges,cli/test-ranges,range-stubs/test-ranges -- -D warnings`, then `cargo test --locked` with the same packages and features, when `Cargo.toml` exists. It runs only the tests that the step `test` did not run, so a test of both builds runs once, in the build that ships. The Cargo feature `test-ranges` turns on the test hooks of domain assessment, so a crate that gets the feature joins this list
15. feature-leak: `cargo metadata` and one `jq` query, when `Cargo.toml` exists. It fails when a dependency entry of a manifest enables `test-ranges` or `test-faults`, or a feature with another name does, such as `default`. So a normal build never has the test hooks or the test-only switches. `scripts/tests/test_check_feature_leak.sh` checks this step and `test-faults` on temporary workspaces
16. web: `cargo run --locked -p xtask -- web-build --check`, when `web/package.json` exists. It installs the npm packages of the lock file, runs the tests of `web/test/`, and builds the page of [web/](web/README.md) twice, in two folders. It fails on a forbidden word, a type mistake, a file above its size limit, or two builds with different bytes. It also opens the first build in the installed Google Chrome, with made-up servers, and fails when a text of a server becomes more than text, when 200 servers need more than 4,000 elements, when the list does not work with keys only, when one step of its selection changes more than 4 elements, or when a broken record leaves a state on the page. It needs the network when the npm cache lacks a package. The Rust programs build without Node

The last line of the output is the result: `check.sh: PASS <sha>` or `check.sh: FAIL <step>`.

*   A PASS gets `-dirty` after the sha when the tree had uncommitted changes.
*   Only a clean PASS counts for a push or a merge.
*   A step that was left out, because the change cannot affect it or because the project does not have it yet, prints `SKIP <step>: <reason>` and does not change the result.
*   A shell test that was left out because nothing that it tests changed prints `SKIP shell-tests (<test>)` and does not change the result.
*   A run with `SEAWALL_CHECK_PART=<part>` runs only some steps, and its last line is `check.sh: PART <part> PASS <sha>`. It is no PASS either.
*   A run with `SEAWALL_CHECK_COMPILE_ONLY=true` starts no test, and its last line is `check.sh: COMPILED <sha>`. It is no PASS and never counts for a push or a merge.

A reused pass:

*   After a clean PASS, `scripts/check.sh` stores the pass in the common git folder, which all worktrees of a clone share. When the same commit is checked again, for example by the pre-push hook, the script reuses the pass. It runs only the tool check and the steps helper-sums-untracked, gitleaks and docs, which keep a secret or a private detail on the machine. It prints `check.sh: reuses the pass of <UTC time>, SEAWALL_CHECK_FRESH=true runs the checks again`, and the last line is the same `check.sh: PASS <sha>`. So a reused pass counts for a push and a merge like the run that stored it.
*   The key of a pass holds `HEAD`, the merge base with `origin/main`, the size that was asked for ("What a run leaves out"), the system and the version of each tool. A pass does not count for another key, for a tree with a change or an untracked file, after 24 hours, or when its file has another form. Without `origin/main`, or when a tool prints no version, the script reuses and stores nothing. So the pass of a selected run never counts for a run of everything, also when a doubt made it run everything. A failed run removes the passes of all three sizes of its commit.
*   A file that Git ignores does not count as untracked. The gitleaks step of a reused pass still reads it.
*   A wrong result of a step that is left out sends nothing off the machine. Such a result can be up to 24 hours old, and some of it can change without a commit: `deny` reads an advisory database, and `web` uses the npm cache.
*   `SEAWALL_CHECK_FRESH=true` runs the checks of its size again and stores the new pass.
*   When `CI` is set, the script neither reuses nor stores a pass.

What a run leaves out:

| Size | When | What runs |
| --- | --- | --- |
| selected | On a laptop by default, and on a pull request for which `integration` does not run every part of the range | The steps and the Rust test programs that the changed files can affect |
| everything | `SEAWALL_CHECK_SELECT=false`, a pull request for which `integration` runs every part, the merge queue without a pass to take, and any doubt | Every step and every test |
| full | `SEAWALL_CHECK_ALL=true`: the daily run and a release | Everything, and the full size of some tests |

*   When `CI` is set, only `SEAWALL_CHECK_SELECT=true` gives a selected run. `ci.yml` sets it on a pull request when the workflow `integration` does not run every part of the range for the change.
*   Each job of `parts` decides this in its step "Choose the size of the check". The step runs `scripts/check-integration.sh --plan` with the variables of the job `plan` of `integration.yml`, so both workflows follow the same rules on the same commit, and neither waits for the other. Only the line `whole=no` of a script that ended well gives a selected run. When the script fails, prints no such line or reaches the time limit of 10 minutes, the job runs everything. When two jobs decide differently, `check` still fails for a test that no part ran or left out by selection. Every part includes `domain`, because the merge queue takes only a run of every case.
*   One failure is no doubt here. When `xtask range-plan` fails and no changed file needs the part `domain`, the range leaves `domain` out, so the plan says `whole=no` and `check` selects.
*   A selected run always has the tool check and the steps helper-sums-untracked, gitleaks, docs, fmt and shell-tests. `xtask check-plan` ([crates/xtask/README.md](crates/xtask/README.md)) gets the files that differ from the merge base of `origin/main` and `HEAD`, with the uncommitted and the untracked ones, and names the other steps and the Rust test programs. A changed crate brings the tests of each crate that depends on it. A Markdown file in the folder of a crate counts only when a row of `READS` names it.
*   helper-build, clippy and the build of the tests always cover the whole workspace. They are left out only together, when no Rust test is selected. With `-p`, cargo chooses other features for outside crates, and that build differs from the one in the merge queue.
*   Some changes run everything: a changed file that no rule names, any `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `scripts/check.sh`, `scripts/lib/`, `.github/workflows/` and `crates/xtask/`. So does a run without `origin/main`, without a changed file or without a whole plan. The script then prints `check.sh: runs everything: <reason>`.
*   A crate that reads a file outside its folder has a row in the table `READS` of `crates/xtask/src/check_plan.rs` ([CONTRIBUTING.md](CONTRIBUTING.md), "A file that a crate reads"). A test fails when the row is missing. It does not see a path that code puts together from parts, so such a miss shows in the merge queue first.
*   A run of everything that passes prints `check.sh: every step ran` before its last line. A selected run, a reused pass, a run that only compiles and a part never print it. For the parts, `scripts/check-parts.sh` prints `check-parts.sh: every step ran` when no part left anything out. On a pull request that ran everything, `ci.yml` then runs the job `whole`, whose name is `every step passed on <tree>`. The merge queue can take that pass, as "A whole pass" below says.
*   `scripts/tests/test_check_select.sh` checks the selection with the real `xtask`.

What runs less often:

*   A shell test that takes long and reads few files can have the comment line `# check.sh runs this test when one of these changes: <paths>`. The paths stand on that line, with a space between them, and a path that ends in `/` is a folder. `scripts/check.sh` lists the files that differ from the merge base of `origin/main` and `HEAD`, with the uncommitted and the untracked ones. When none of them is on a path of the line, it leaves the test out. A run of everything still runs the test. The test itself, `scripts/check.sh`, `scripts/tests/lib/`, `scripts/lib/` and `.github/workflows/` always count. Without `origin/main`, or after a git error, every test runs. A path that does not exist fails the step, so that a rename cannot turn a test off. Name every file of the repository that the test runs or reads. A test without the line always runs. `scripts/tests/test_check_on_change.sh` checks these rules. It also fails when a test reads a file as `$root/<path>` and its line does not name it. It does not see a file that a test reads in another way.
*   `SEAWALL_CHECK_ALL=true` runs every test in its full size. In `scripts/check.sh`, it runs everything and gives the stress test of `crates/range-test/src/domain/tests.rs` 500 scripts instead of 20. In the range test, the case `refused-forced` sends its whole list to every machine. The daily run and the run before a release set it, and nothing sets it on a pull request or in the merge queue.

Each feature adds its checks to `scripts/check.sh` in the same task that adds the code they check.

A Rust test that cannot run on a machine calls `skip` of `crates/cli/tests/support/skip.rs` with the reason, which prints a line that starts with `skipped:`, and fails the test when `CI` is set.

`helper/SHA256SUMS` is a build output, and nobody commits it. `helper-build` writes it, with the digest of the helper's inputs in `helper/SHA256SUMS.inputs`. The inputs are `Cargo.lock`, `Cargo.toml`, `rust-toolchain.toml` and every file below `crates/helper`, `crates/protocol` and `crates/xtask`, without Markdown files and without names that start with a dot. The build script `crates/gateway/build.rs` compares the digest with the tree. Missing sums fail every build of the gateway. Sums of other sources fail a release build and give a warning in a debug build. After a change to an input, run `helper-build` again. Git holds the sums of a release only, in `helper/SHA256SUMS.release`, which is empty until the first release. Only a release task changes that file and `helper/SHA256SUMS.previous`, as [CONTRIBUTING.md](CONTRIBUTING.md), "Releases", says. The list of inputs is in `crates/xtask/src/inputs.rs` and in the job `helper-build` of `ci.yml`, and a test compares the two.

The workflow `.github/workflows/ci.yml` (workflow `ci`) runs `scripts/check.sh` on every pull request, in the merge queue and on each push to `main`. On a pull request and in the merge queue, its job `parts` runs one job for each part of the script, and the job `check` judges them ("The parts of a run" below). In every other event, `parts` is one job, `check (all)`, that runs every step. A pull request gets a selected run, or a run of everything when the workflow `integration` runs every part of the range for the change ("What a run leaves out" above). The merge queue runs everything, or takes the pass of a pull request that ran everything on the same tree ("A whole pass" below). A push to `main` only compiles (`SEAWALL_CHECK_COMPILE_ONLY=true`): it runs the tool check, helper-sums-untracked, gitleaks, docs, fmt and helper-build, then clippy and the builds of test, test-faults and test-ranges, and it builds `record-trace`, which two shell tests run. It fills the cache for every part and starts no test, because the merge queue tested the commit. The jobs run on the GitHub-hosted runner `ubuntu-26.04`. A pull request from a fork runs them too. This repository never uses self-hosted runners, because there fork code runs on the owner's network. Each job first installs the tools that its part needs, of these: the Rust toolchain of `rust-toolchain.toml`, cargo-deny, gitleaks, shellcheck, jq, python3, everystate, Node.js and zig, each at a pinned version (rule 20), so that CI uses the same versions as a laptop, whatever the image ships. Node.js is the exception: a laptop can have any version from 22.12.0. zig comes from the first of several sources that delivers it (`scripts/fetch-pinned.sh`), and each source is checked against the same pinned checksum. `openssl` is the one of the runner image. In the part `shell`, one step then installs the npm packages in `web/` without their install scripts and runs `npm audit signatures`, which checks that the npm registry signed each one, before a package runs. The job then calls `scripts/check.sh`, so every check of the script also runs on a laptop. The job also installs sccache at a pinned version and caches Rust compile output in the GitHub Actions cache. A run can restore the cache of `main`, which the push runs write. A run in the merge queue only reads the cache (`SCCACHE_GHA_RW_MODE`), because no later run can restore the cache of its branch. A cache miss makes the job slower and does not change its result. The job fails when the last line is not the clean PASS of its part or of the whole run, or a clean `COMPILED` on a push to `main`: a result with `-dirty` or `tool-skips=` fails it too. On a pull request, a last step of the part `lint` runs `xtask test-lines` and shows the lines of tests and of the product before and after the change, in the job summary and in a notice. It is information only and cannot fail the job. `daily.yml` calls the workflow too, as described below. The job `check` is not the `integration` gate and its workflow is not a gate file, so `scripts/merge.sh` does not wait for it before a merge. On the path of GitHub's merge queue, `scripts/merge.sh` reads the job's `merge_group` run on the merge commit after the merge, to accept a merged tree that differs from the checked tree. Renaming the workflow file or the job breaks that check.

The parts of a run:

`SEAWALL_CHECK_PART=<part>` makes `scripts/check.sh` run one part of its steps, in their order. Without it, the script runs every step, as on a laptop, in the daily run and for a release. `scripts/lib/parts.sh` holds the table of the parts:

| Part | Steps |
| --- | --- |
| `tests-1` | helper-build, test: the tests of `gateway` and `protocol` |
| `tests-2` | helper-build, test: the tests of every crate that no other part names |
| `tests-3` | helper-build, test: the tests of `helper`. Then test-faults and test-ranges |
| `shell` | specs, shell-tests, web |
| `lint` | helper-sums-untracked, gitleaks, docs, fmt, helper-build, clippy, deny, shellcheck, cli-check, feature-leak |

*   A new step of `scripts/check.sh` goes into the table too. A part fails at a step that no part has.
*   Each part checks only the tools that its steps need.
*   Each part with Rust tests builds the tests of the whole workspace, because `-p` changes the features of outside crates. `PARTS` in `crates/xtask/src/test_run.rs` says which part runs the tests of a crate. Each of the three parts lists the tests of every crate, also those that another part runs.
*   The last line of a part that passed is `check.sh: PART <part> PASS <sha>`. It is no PASS and never counts for a push or a merge. A part neither reuses nor stores a pass, and never prints `check.sh: every step ran`.
*   With `SEAWALL_CHECK_RECORD=<folder>`, a part that passed writes its steps and its list of tests to that folder. `ci.yml` uploads them as the artifact `check-part-<part>`, which GitHub keeps for 7 days. After that, a rerun of the failed jobs fails, and only a rerun of all jobs helps.
*   The job `check` is the required check and always runs. It runs `scripts/check-parts.sh`, which fails when a part failed, was cancelled, was skipped without a pass of the pull request, or did not run. It also fails when a record is missing or is of another commit, when a step is missing, and when a Rust test ran in no part or in two. A selected run can leave steps and tests out, and its records name them.
*   The records come from jobs that ran code of the pull request, so the script prints only names of the exact form.
*   In the merge queue, the job `pass` looks for the pass of the pull request. With one, no part runs, and `check` passes.
*   `scripts/tests/test_check_parts.sh` checks that the parts together run the same steps and tests as one run, each broken record and result, and the jobs of `ci.yml`.

Four more jobs of `ci.yml` check the helper build, on the same events. Only the Linux half is needed for a merge, and a release needs both systems. When a workflow calls `ci.yml` with the input `without-macos`, as `daily.yml` does, `helper-build-macos` and `helper-compare` do not run.

*   `helper-build`, shown as `helper-build (linux)`, runs `helper-build` on `ubuntu-26.04`, for the head and for the base.
*   `helper-build-macos`, shown as `helper-build (macos)`, runs it on `macos-26`, for the head.
*   `helper-sums` needs `helper-build` only, so it does not wait for a macOS machine. It runs `scripts/helper-sums.sh linux`, which fails when the Linux build failed or its checksums are missing or malformed. It always runs, because GitHub takes a skipped required check as passed.
*   `helper-compare` needs both builds and runs `scripts/helper-sums.sh compare`. It fails when the two systems gave different checksums. When the macOS build did not pass, it prints `NOT COMPARED` with the result of that job and passes. It never holds a merge, because its result can come after the merge. When its summary shows different checksums, the build is not reproducible, and a release fails until that is fixed.

GitHub can take most of an hour to give up on a macOS machine, and then shows `helper-build (macos)` as cancelled. The jobs that need it get the result `abandoned`, a word that the GitHub documentation does not name. That check next to a `helper-compare` with `NOT COMPARED` needs no fix and no rerun. `scripts/merge.sh` and the ruleset read the check `check` and not the whole run, so the merge goes on. A tool that reads every check, such as `gh pr checks`, still reports the pull request as failed. A failed `helper-build (macos)` is a broken build on macOS: read its log.

The job summary of `helper-sums` shows the lines of the base and of the head, so a reviewer reads there whether the helper changed. The base is the first parent of the tested commit. When no input of the helper changed, its lines are those of the head. When the base does not build, the summary says so and the job goes on, so that a fix of a broken `main` can merge. The artifacts come from jobs that ran code of the pull request, so the script prints only lines of the exact form. `scripts/tests/test_helper_sums.sh` checks the script and the jobs. It also checks that the daily run and a release turn `SEAWALL_CHECK_ALL` on, and that the job `integration` of `integration.yml` always runs and needs both jobs before it.

The workflow `.github/workflows/daily.yml` (workflow `daily`, jobs `ci`, `integration` and `copies`) runs everything every day at 03:41 UTC on `main`, and when a person starts it by hand. It calls `ci.yml` and `integration.yml` with `SEAWALL_CHECK_ALL=true` in effect, `scripts/check.sh` undivided in one job, the leg `domain` and the undivided legs `newest` and `older` of the range, and `copies.yml`. It leaves out the two macOS jobs, because a missing macOS machine is normal and a called workflow has one result for all its jobs. The push run of `ci.yml` on `main` compares the two systems for each merge. The workflow has `contents: read` and `actions: read` only, so it is not a workflow with a write token. It starts on no pull request, so it is not a gate either. GitHub mails a failure to the person who last changed the line with its time. Before the first merge of a day, the coordinator reads the newest run with `gh run list --workflow daily.yml --branch main --limit 1`. When it failed, the coordinator opens a fix task at once.

The workflow `.github/workflows/copies.yml` (workflow `copies`, jobs `kvm`, `without-kvm`, `shelf (newest)` and `shelf (older)`) prepares the tests of a copy of a server. The copy machine is not built yet, so a systemd unit with no work runs in its place. The jobs `kvm` and `without-kvm` differ only in whether this unit gets `/dev/kvm`. Each of the two starts the range machine `debian-default` with `range/up.sh --machine`, and runs `seawall-range-test --suite copies` as root ([range/README.md](range/README.md), "The witness"). They run on the GitHub-hosted runner `ubuntu-24.04`, for the reason in the design, "Test range". The two jobs `shelf` start the default machines of the range and run the case `copy-shelf` of the range test, which gets the packages of these machines from the public archives. They run on `ubuntu-26.04` and need no root. The range test leaves this case out of a run of every case, so the workflow `integration` never runs it. The workflow has `contents: read` only and no secrets. `daily.yml` calls it, and a person can start it by hand. It starts on no pull request and in no merge queue, so no check of a pull request needs it, and it is not a gate file. But a failed job makes the full run fail, so it stops a release, holds back every heavy merge (rule 8) and needs a fix task at once. Each step has a time limit, and the limit of each job is above the sum of its steps, because a job at its own limit is cancelled and can lose the logs. `scripts/tests/test_advisory_feeds.sh` checks these limits and the rustup pin, and `scripts/tests/test_helper_sums.sh` checks its rights and that `daily.yml` calls it.

The workflow `.github/workflows/release.yml` (workflow `release`, jobs `build`, `build-macos`, `daily`, `publish` and `not-published`) runs only when a version tag `vX.Y.Z` is pushed. Its job `build` checks that the tagged commit is on `main` and rebuilds both helpers with `cargo run --locked -p xtask -- helper-build --check-release` through the rustup that `integration.yml` pins. It has `contents: read` only, because the build runs code of every dependency. Its job `build-macos` runs the same build and comparison on `macos-26`, also with `contents: read` only, and uploads its checksums. Its job `daily` calls `daily.yml`, so every test runs in full on the tagged commit. It has `contents: read` and `actions: read`. Its job `publish` needs both builds and `daily`, and runs no cargo: it compares the helpers of Linux and the checksums of macOS with `helper/SHA256SUMS.release` again and publishes a GitHub release with both helpers of Linux, `helper/SHA256SUMS.release` under the name `SHA256SUMS` and, when it is not empty, `helper/SHA256SUMS.previous`. The job `publish` has `contents: write`, the only `contents: write` token of any workflow here, and the workflow grants nothing else. When `build-macos` does not pass, also because no macOS machine came, or when `daily` does not pass, nothing is published. The job `not-published`, which has no rights, then fails with each reason and the command for a rerun. The only other write tokens are `issues: write` of `advisory-feeds.yml` and of `drift.yml`. Every workflow with a write token, `release.yml`, `advisory-feeds.yml` and `drift.yml`, waits for the owner's `Accepted by: owner <full sha>` comment on a pull request that changes it, as for a gate file (rule 8). None of them is a gate file of `scripts/merge.sh` or `.agents/task.json`, because none runs on the pull request that changes it: `release.yml` runs only on a tag, and the other two only on their schedule or by hand. [CONTRIBUTING.md](CONTRIBUTING.md), "Releases", says how a release is made.

The workflow `.github/workflows/advisory-feeds.yml` (workflow `advisory-feeds`, jobs `feeds` and `issue`) runs `seawall-fetch` on every default source once a week, on Monday at 05:23 UTC, and when a person starts it by hand. It runs on the GitHub-hosted runner `ubuntu-26.04`. It starts on no pull request, merge queue or push, so it is not a gate. The workflow grants nothing, and each job names its rights. The job `feeds` builds and runs the program and has `contents: read` only, because the build runs code of every dependency. Its checkout gets that token. The job `issue` has `contents: read`, for its checkout, and `issues: write`. Its checkout and its last step get that token. It runs no cargo and no file of the job `feeds`: it checks out the script again, at the commit of the run. In `feeds`, `scripts/advisory-feeds.sh fetch` prints the number of entries and the file size of each release. It fails when one release fails, also when the others converted, and when a release has no entry. A failed job uploads its error lines as the artifact `feed-errors`. When `feeds` does not succeed on `main`, the job `issue` runs `scripts/advisory-feeds.sh issue`, which opens the issue "Advisory feed changed", or adds a comment to the open one that `github-actions[bot]` opened. The artifact is untrusted data: the script takes only the printable text of the error lines, at most 50 lines of 500 characters, and reads no link and no file that is not regular. The text holds these lines and a link to the run. Without error lines, one sentence says why, such as a failure before the conversion. Nothing closes the issue: a person does that after the fix, and a later failure then opens a new one. Each step has a time limit, and the limit of each job is above the sum of its steps, because a job at its own limit is cancelled and uploads no error lines. The job `issue` still runs then. It does not run when a person cancels the run. The limit of the feeds step covers two feeds, so a source with a new feed URL needs higher limits. Runs of one branch wait for each other, and a run on another branch never waits with those of `main`. When the checkout of `issue` fails, no issue opens, and only the red run shows the failure. `scripts/tests/test_advisory_feeds.sh` checks the script with a stub `seawall-fetch` and a stub `gh`, a second failure that updates the open issue and an errors file with control characters among the cases, and checks the workflow's triggers, the rights of each job, its pins and its time limits. [CONTRIBUTING.md](CONTRIBUTING.md), "Scheduled jobs", says how to start the workflow by hand and how to turn it on again.

The workflow `.github/workflows/range-disks.yml` (workflow `range-disks`, jobs `disks (newest)` and `disks (older)`) makes the prepared disks of the range ([range/README.md](range/README.md), "Prepared disks"). It runs on each push to `main`, every day at 05:23 UTC, and when a person starts it by hand on `main`. When no successful run on `main` has a record of tested disks with the digest of the current inputs, or the cache lost them, a job makes the disks of two distributions, runs every case of the range test on machines started from them, and saves the disks only when all cases pass. Each job then reads the disks back from the cache, checks them, and uploads the record, a small artifact whose name has the digest, the entry of the cache and the SHA-256 of the archive. It has `contents: read` and `actions: read` only, the second one to read the earlier records, and no secrets. No other workflow saves these entries: a run of a pull request or of the merge queue only reads them. It is not a gate. When it fails, the range tests go on with the full setup and take longer.

The workflow `.github/workflows/drift.yml` (workflow `drift`, jobs `drift` and `issue`) compares the newest daily cloud images with `checks-library/expected/` once a week, on Wednesday at 12:17 UTC, and when a person starts it by hand. It runs on the GitHub-hosted runner `ubuntu-26.04`. It starts on no pull request, merge queue or push, so it is not a gate. The workflow grants nothing, and each job names its rights. The job `drift` starts the four default machines with `range/up.sh --drift` ([range/README.md](range/README.md), "The drift images") and runs the case `default-expected` of the range test. It has `contents: read` only, because it runs code of every dependency and boots downloaded images. A failed job uploads the output of both commands as the artifact `drift-log`. The job `issue` has `contents: read` and `issues: write`, and runs only `scripts/drift.sh` of its own checkout. When `drift` does not succeed on `main`, it opens the issue "Distribution drift", or adds a comment to the open one that `github-actions[bot]` opened. The artifact is untrusted data: the script takes only the printable text of the lines about the images, the machines and the checks, at most 200 lines of 200 characters. Nothing closes the issue: a person does that after the fix. The time limits, a cancelled run and runs of two branches work as for `advisory-feeds.yml`, and both scripts use `scripts/lib/issue.sh`. `scripts/tests/test_drift.sh` checks `range/up.sh --drift` with a stub `curl`, the issue with a stub `gh`, and the workflow's triggers, rights, pins and time limits. [CONTRIBUTING.md](CONTRIBUTING.md), "Scheduled jobs", says what to do with a difference.

When to run the checks in a task:

*   While you iterate, run targeted checks only: the cargo tests and linters of the crates you changed, shellcheck for shell files, and `scripts/check_docs.py` for Markdown.
*   Run `scripts/check.sh` (a selected run is enough) once before each diff-review round and once before each push, plus one rerun after a fix when it fails. The pre-push hook runs it on every push too (rule 9), and reuses the pass of a commit that passed on the machine.
*   Wait for `scripts/check.sh`, an integration run or CI in one command that blocks until the result, such as `scripts/check.sh > <log> 2>&1; tail -1 <log>` or `gh run watch <run id> --exit-status` for the `integration` run, with a timeout longer than the run, or end your turn. When the command moves to the background, end your turn. Never poll repeatedly. The one exception is the `rebase-clean` step of the runner's rebase mode. It starts `scripts/rebase-clean.sh` in the background and waits for its exit file, with checks at most every 60 seconds, for up to 40 minutes.

### The integration check

The range tests of the design start virtual machines, which need hardware virtualization, and the containers of the domain range, which need Docker. So they cannot run in `scripts/check.sh`. The workflow `.github/workflows/integration.yml` (workflow `integration`, jobs `plan`, `programs`, `range`, `passed` and `integration`) runs them. A pull request runs only the cases that its change can affect. The merge queue, the daily run and a release run every case. The workflow has no run on `main`, because the merge queue tests the commit that `main` moves to. `daily.yml` calls it every day and for a release. It runs on the GitHub-hosted runner `ubuntu-26.04`, as "Test range" in the design says, and never on a self-hosted runner. CI never reaches the owner's homelab: the job starts its own range on the runner. Every job has a read-only token and no secrets.

A leg with machines of a pull request or of the merge queue starts them from the prepared disks of `range-disks.yml`, when the cache has disks that fit. Otherwise a machine gets the full setup, and the log says why. A pull request can store an archive of its own in the cache. So the job `plan` reads from the artifacts of successful runs of `range-disks.yml` on `main` which archives count, and a leg unpacks no other (`scripts/range-disks.sh`). Never let a leg unpack an archive before that check. The daily run and a release always do the full setup, so an error in it can show there first.

The job `plan` runs `scripts/check-integration.sh --plan`. It has `actions: read` as well, to read earlier runs. It fails when the legs that it chose do not run every case of the parts once on each distribution. On a pull request, each job of `parts` in `ci.yml` runs the same command, with `contents: read` only, and reads `whole` ("What a run leaves out" above). The script prints these outputs:

| Output | What it says |
| --- | --- |
| `run`, `reason` | Whether a leg runs, and why |
| `parts`, `cases` | The parts of the range that run, `every` for all of them, and their cases |
| `left` | Each part that does not run, with its cases and the reason |
| `domain` | Whether the leg `domain` runs |
| `tree`, `whole` | The tree of the commit, and whether every case runs on it |
| `legs` | The entries of the matrix |
| `builds`, `programs` | Whether the job `programs` runs, and the sets that it builds |

A part is a set of cases that a change picks together or not at all. The table `range_parts` in `scripts/check-integration.sh` has the parts and their cases. The table `range_legs` below it has the legs and theirs. No other file has these lists. `xtask range-plan` ([crates/xtask/README.md](crates/xtask/README.md#range-plan)) has the rules that pick the parts for a change. Tests compare the two, and fail when a case is in no part or when a file that the range reads has no rule.

| Part | What picks it |
| --- | --- |
| `build` | The crates that only `copy-fetch` needs, and each of the next three parts |
| `gateway` | The gateway, the executor, the command line, `record-trace`, `specs/` and what they are built from |
| `setup` | The crate `setup`, and the uninstall command |
| `feed-service` | The crate `fetch`, the gateway, `packaging/`, `docs/install.md` and the test data of `advisories` |
| `helper`, `restarts` | Only a change that picks every part |
| `aarch64` | A file that the aarch64 tests of the helper read, and a change that picks every part |
| `domain` | A changed file that is not on the list of the files that the domain range cannot read |

Every part but `domain` runs for a change of a gate file, `scripts/lib/`, a manifest, the lock file, the toolchain, `crates/xtask/`, `crates/range-test/`, `range/` without `range/domain/`, `checks-library/`, `helper/` or a crate that every machine or every case needs. So does a path that no rule names, and a plan that fails or is cut off. For the gate files, `scripts/lib/`, `crates/xtask/`, `.cargo/`, the root manifest, the lock file and the toolchain, the script decides this itself and does not ask `xtask`, so a pull request that changes the rules cannot select for itself.

On a pull request, no leg runs in three cases:

*   `light`: every changed file is on a light path. The light paths are any `*.md` file, `docs/` and `.claude/`, without `docs/install.md` and `docs/designs/check_library.md`, which the range reads. A renamed file counts as both its old and its new path. A missing base, an all-zero base or a failed `git` command counts as heavy.
*   `nothing`: the change can affect no part.
*   `carried <old head>`: a push to a pull request on `main` was a clean rebase of a head whose legs passed. The conditions are in the list below. After any error, the range runs.

A pull request selects and carries only while `main` has GitHub's merge queue, because the queue then runs every case. Without the queue, or when GitHub does not say, a heavy pull request runs every leg.

The plan carries the pass of the old head when all of these hold:

*   Both heads have the same number of commits above `main`, more than 0, and none is a merge commit.
*   `git range-diff --creation-factor=100` pairs every commit, with no changed line.
*   The gate files are the same at both heads.
*   The newest pull request run on the old head passed, and it has a passing `range (...)` job for each leg that the new head needs. A light or carried run has no such job, so the carry follows one push only.
*   The job `passed` of that run names every part that the new head needs.

A whole pass:

In the merge queue, every case runs, also for a light change. The parts of `ci.yml` run every step there. Each of the two workflows takes the pass of the pull request instead when `scripts/check-integration.sh --whole-pass <workflow file>` finds that all of these hold. The job `plan` of `integration.yml` and the job `pass` of `ci.yml` run this command, and the jobs `integration` and `check` accept its answer. After any error of the search, everything runs.

*   The newest pull request run of the same workflow on the head of the pull request passed. For `ci.yml`, its jobs `check` and `whole` passed, because no merge waits for its macOS jobs.
*   Nothing was left out: the run has the job `every case passed on <tree>`, or `every step passed on <tree>` for `ci.yml`. A selected, a light and a carried run have no such job. When a change needs every part of the range, its pull request runs everything in both workflows, so both can have it.
*   `<tree>` is exactly the tree of the commit in the queue.
*   The run was created less than 24 hours ago. A rerun does not make it younger.

The daily run and a release never select, carry or take a pass.

The job `range` is a matrix of legs that run at the same time. When one leg fails, GitHub cancels the others. The table gives the variables of `scripts/check-integration.sh` for each leg, without their start `SEAWALL_INTEGRATION_`.

| Leg | `PART` | `CASES` | What it runs | When | Minutes |
| --- | --- | --- | --- | --- | --- |
| `newest-gateway`, `older-gateway` | `machines` | Its cases | `build`, the check cases, the fix cases with a gateway, `signed-plans` and `verify-chain`, on six machines | In the merge queue, and on a pull request when the plan picks one of their cases | 60 |
| `newest-services`, `older-services` | `machines` | Its cases | `build`, `guard-reverse`, `way-in`, `check-service`, `refused-forced`, `hardware-keys-only`, `setup` and `feed-service`, on six machines | The same | 60 |
| `newest-restarts`, `older-restarts` | `machines` | Its cases | `firewall-persist`, `firewall-reload-idle`, `state-kinds`, `by-hand`, `way-in-cut` and `way-in-old`, on the two planted machines | The same | 60 |
| `newest-reload`, `older-reload` | `machines` | Its cases | `firewall-reads`, `firewall-reload-busy` and `firewall-load-tables`, on the two planted machines | The same | 60 |
| `newest`, `older` | `machines` | Unset | Every case in one order, on six machines | Every other event: the daily run and a release | 90 |
| `aarch64` | `aarch64` | Unset | The aarch64 tests of the helper | When the plan picks the part `aarch64`, and for every other event | 60 |
| `domain` | `domain` | Unset | The domain range | When the plan picks the part `domain`, and for every other event | 60 |

A leg `newest-...` or `newest` has Debian 13 and Ubuntu 24.04, and a leg `older-...` or `older` has Debian 12 and Ubuntu 22.04.

The rows of the table `range_legs` are the legs. To move a case to another leg, move its name there. A new case needs its name in `CASES` of `crates/range-test/src/main.rs`, in `range_parts` and in `range_legs`. These rules hold, and tests fail without them:

*   Each case is in one leg. Only `build` is in several, because it checks the programs that the cases of its leg use.
*   `verify-chain` checks the records of every case with a gateway, and the step `conform` reads the calls of `signed-plans`. So all of them are in one leg. So are `fix-closes` and `reverse`.
*   A row with the word `planted` starts the planted machines only, so it has only cases that use no other. A test reads that from the source of the case, so a new case needs no more entry for it.
*   A run has at most ten legs, with `aarch64` and `domain`, and three jobs `programs`, because the account has 20 jobs at the same time and `ci.yml` needs some of them.

The slowest leg sets the time of the run, so keep the times of the legs about equal.

The split makes one point weaker. In the divided legs, no case runs after a case of another leg. In the undivided legs, for example, `way-in`, `check-service` and `setup` run after the fix cases and after restarts and reloads of the planted machines, `by-hand` runs after the three cases that reload the firewall, and `firewall-persist` runs after the fix cases. A fault that shows only in such an order passes a pull request and the merge queue. The daily run and the run before a release find it, because only they run the undivided legs.

A new push to a pull request ends its older run. So does a new run of the same entry of the merge queue on the same base, because it has the same ref. When an entry ahead drops out of the queue, the entries behind it get a new base and so a new ref. Their older runs then go on until they end. A daily run and a release are never ended.

The list of the files that the domain range cannot read is in `scripts/check-integration.sh`, between the two comments `The domain leg cannot read these: begin` and `end`. A path that nobody thought of runs the leg. A test in `crates/xtask/src/inputs.rs` fails when a crate on the list becomes part of an image of the domain range. `scripts/tests/test_check_integration.sh` fails when a change of a file that the domain suite opens when it runs, such as `scripts/verify_chain.py`, starts no leg `domain`.

The job `passed` does nothing but carry a name, after every set of programs was built and every leg passed, or when the plan skipped them. The name is `every case passed on <tree>`, `parts <list> passed on <tree>` or `no range: <reason>`. The carry, the merge queue and `scripts/merge.sh` read it.

The last job, `integration`, always runs. It runs `scripts/check-integration.sh --result`, which passes in two cases only:

*   The plan said `run=yes`, and `range` and `passed` succeeded. The job `programs` built each set of programs that the legs use, or the legs use none and it was skipped. The parts that ran and the parts that were left out are together every part and every case of the table in the script, once each, and each part that was left out has a reason. The legs are exactly those that the parts need, and those of each distribution run every case of these parts once. Only a pull request leaves a part out.
*   `range` and `programs` were skipped, `passed` succeeded, and the plan gave a reason that the event allows: `light`, `nothing` or `carried <old head>` on a pull request, and `whole run <run id> on <tree>` in the merge queue.

A failed, cancelled or abandoned job, a skip without a reason, a case that the plan forgets and a missing value all fail it. It reports on every pull request and every entry of the merge queue, and `main` requires it. `scripts/merge.sh` reads the check of that name. The paragraphs below describe one leg.

The runner image has Docker with Compose v2, which the domain range needs. When `docker compose version` fails, the leg `domain` installs `docker.io` and `docker-compose-v2` from the runner's distribution. The legs with machines install QEMU, the UEFI firmware and the tools of `range/up.sh` from the runner's distribution. The leg `aarch64` installs `qemu-user` and `qemu-user-binfmt`. It checks that the binfmt entry `/proc/sys/fs/binfmt_misc/qemu-aarch64` exists and is `enabled`, because the tests start the aarch64 helper as a child process. A leg with machines whose cases include `verify-chain` also installs everystate from its release tarball, checked against its SHA-256 (rule 20). Every leg installs the Rust toolchain of `rust-toolchain.toml` through a pinned rustup. The runner's user cannot open `/dev/kvm` at first, so the legs with machines add this udev rule and reload the rules:

```text
KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"
```

Then the leg only calls `scripts/check-integration.sh <base sha>`, with an empty base, because the job `plan` has already decided that the change is heavy. The script has two steps:

1.  It lists the files that changed from the merge base of the base and `HEAD` to `HEAD`. For a light change, as defined above, it prints `check-integration.sh: PASS light` and stops. This step serves a run by hand with a base. An empty base counts as heavy.
2.  For a heavy change, after the setup checks below, it runs the tests of the helper for `aarch64-unknown-linux-musl` under `qemu-aarch64`, with `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` from the repository root. When they fail, it prints `check-integration.sh: FAIL aarch64`, starts no range and touches nothing in `<dir>`. Then it runs the domain range, as the paragraphs below say. Then it runs the machine range: `helper-build` with the download of the images next to it, then `range/up.sh` with the release builds next to it, as "The builds" below says, then one call of the built range test, `target/release/seawall-range-test --run <dir>/run --export <dir>/fixes-record --out <dir>/signed-plans-record --built <dir>/build.<token>` (step label `range-test`, [crates/range-test/README.md](crates/range-test/README.md)). The call runs every range case except `copy-shelf`. Its case `verify-chain` copies the checked export of the fix cases' record to `<dir>/fixes-record`, and its case `signed-plans` writes one line per helper call to `<dir>/signed-plans-record/signed-plans.jsonl`. Last comes the step `conform`: `seawall-record-trace` ([crates/record-trace/README.md](crates/record-trace/README.md)) converts `<dir>/fixes-record` into traces in `<dir>/traces`, and `everystate conform` checks each plan against `specs/Record.tla` and `specs/FixFlow.tla` ([specs/README.md](specs/README.md), "Trace conformance"). Then `seawall-record-trace --signed-plans` converts the helper calls into one trace, and `everystate conform` checks it against `specs/SignedPlans.tla`. A missing file of helper calls, or a trace that does not conform, prints `check-integration.sh: FAIL conform`. The step reads only `<dir>/fixes-record` and `<dir>/signed-plans-record`, so it runs after `range-test`, and its failure does not hide the results of the range test. Then `range/down.sh` runs from a trap. A failed or interrupted `range/up.sh` runs `range/down.sh` itself, and the trap runs it again when `<dir>/run/` is still there. It removes `<dir>/fixes-record/` and `<dir>/signed-plans-record/` of an earlier run before `range/up.sh`. When `<dir>/run/` or `<dir>/domain/run/` exists before the run, or when a run with the machine range and the case `verify-chain` finds that `everystate --version` is not `everystate 0.4.14`, it prints `check-integration.sh: FAIL setup` and touches nothing. On a failure it prints the last 50 lines of each console log of the run, the logs of a variant start (`<machine>.<variant>.console`) among them. The last line is `check-integration.sh: PASS range` or `check-integration.sh: FAIL <step>`, where the step is `setup`, `aarch64`, `domain <case>`, `domain`, `build`, `up`, `range-test`, `conform`, `down` or `interrupted`.

The domain range is the containers of [range/domain/](range/domain/README.md), in the folder `<dir>/domain/`. The step runs `cargo run --release --locked -p range-test -- --suite domain --run <dir>/domain`, which starts the containers, runs the cases and stops the containers. `range/domain/up.sh` first runs `helper-build`, because the image `builder` compiles the gateway, which embeds `helper/SHA256SUMS`. When a case fails, the step is `domain <case>`, read from the last line of the range test. It is `domain` alone when that line is missing. A failure starts no virtual machine, and the script prints the last 50 lines of each `<dir>/domain/logs/*.log`.

`SEAWALL_INTEGRATION_PART` chooses what step 2 runs. It is `all`, the default, or a comma-separated list of `aarch64` (the aarch64 tests), `domain` (the domain range) and `machines` (the machine range and `conform`). They always run in that order. Only `machines` needs everystate, and only with the case `verify-chain`. An empty, unknown or repeated entry is `FAIL setup`.

`SEAWALL_INTEGRATION_DISTRIBUTIONS` names the distributions of the machine range, as a comma-separated list such as `debian-12,ubuntu-22.04`. The script passes it as `--distribution` to `range/up.sh` and to `seawall-range-test`. Unset, the range has every machine. A value that does not match `[a-z0-9.,-]+` is `FAIL setup`.

`SEAWALL_INTEGRATION_CASES` names the cases of the machine range that run, as a comma-separated list, and the script passes it as `--cases` to `seawall-range-test`. Unset, every case runs. A value of another form, or with a name that is not in the table `range_parts`, is `FAIL setup`. In a workflow run of a pull request or of the merge queue, the plan gives each leg of the machine range its distributions and its cases. There, a machine range without one of the two lists is `FAIL setup` too, because it runs again what the other legs run. The script knows the event from `GITHUB_EVENT_NAME`, which the runner sets. The list of the cases decides three more things:

*   Without the case `verify-chain`, the run writes no record, so the script leaves out `--export`, `--out` and the step `conform`.
*   Without the case `build`, the script builds the range test only and leaves out `--built`.
*   When every case of the list is in a leg with the word `planted`, `range/up.sh` gets `--planted` and starts the planted machines only.

`SEAWALL_INTEGRATION_PROGRAMS` names the sets of programs that come from the job `programs`, as a comma-separated list: `runner`, then `host` and `machines` when a case uses them. `SEAWALL_INTEGRATION_PROGRAMS_DIR` is the folder that they are downloaded to. The plan gives each leg of the machine range its sets. Unset or empty, the script builds the programs itself, as in a daily run, in a release and on your machine. In a workflow run of a pull request or of the merge queue that is `FAIL setup`, and so is a list of another form.

The job `programs` builds each set once, on a runner of its own, from the commit of the run:

| Set | Programs | Legs |
| --- | --- | --- |
| `runner` | The range test, `seawall-record-trace`, and `seawall-copy-fetch`, which no case of a leg uses | Every leg with machines |
| `host` | `seawall`, `seawall-executord` and the two gateways, the one of the tree and the changed one | The legs with a case that uses a gateway |
| `machines` | `seawall-setup`, `seawall-fetch` and the static gateway | The legs with `setup` or `feed-service` |

*   The job starts together with the legs, so a leg sets up its machines while the programs are built. The legs do not need the job. When its machines are ready, a leg waits for its sets.
*   `cargo run --locked -p xtask -- range-programs make` makes a set with the calls of cargo of `seawall-range-test --build`: the release profile, and the changed copy of the tree. It writes a list with the commit, the run, the digest of `helper/SHA256SUMS` and the SHA-256 of each program.
*   The job uploads the set as the artifact `range-programs-<set>`. The action `.github/actions/range-programs` downloads it in the background of the leg. It asks about every 20 seconds, for about 30 minutes, because no event tells a job of an artifact. That is the 20 minutes of the job and 10 more in which it can wait for a free runner. It has no token and names no run, so it finds artifacts of its own run only.
*   `xtask range-programs take` makes the list again from the bytes that came and from the commit, the run and the helper of the leg. It copies the programs only when the two lists are the same. A set that is missing, late or another one is `FAIL build`. A leg never builds a program in its place.
*   When the job `programs` gets no runner in that time, its legs end with `FAIL build` and free their runners, so the job can then run, and a rerun of the failed jobs takes its sets.
*   A rerun of the failed jobs takes the sets that an earlier attempt of the same run built. GitHub keeps them for 7 days. After that, rerun all jobs.

The builds:

*   The script first runs `cargo run --locked -p xtask -- helper-build`. It gives the helper to `range/up.sh` in `SEAWALL_RANGE_HELPER`, so that nothing writes `helper/SHA256SUMS` while the build of the gateway reads it.
*   Next to `helper-build`, `range/up.sh --fetch` downloads the images of the machines that start. When it fails, the run goes on, and `range/up.sh` tries the download again. `range/up.sh` alone gets the package lists, so that their time limit counts once.
*   Without the sets of the job `programs`, the release builds start in the background when the helper is there, with the lowest priority. They do not wait for the download. `range/up.sh` does, and then starts the machines next to the builds. The builds are the range test, the programs of its case `build` that the cases use (`seawall-range-test --build <dir>/build.<token>`) and `seawall-record-trace`.
*   The script starts the built range test itself. `cargo run` gives the program variables with which its own builds, and the next build of the range test, compile `ring` again.
*   The output of the builds goes to `<dir>/build.<token>.log` and that of the download to `<dir>/build.<token>.fetch.log`. The script prints each when its job has ended. The token is that of the run, so no run reads or removes the builds of another.
*   A failed `helper-build` or a failed build is `FAIL build`, and no case runs. A failed build is seen once `range/up.sh` has ended. A failed start is `FAIL up`, also when a build failed as well.
*   After a failed start or a signal, the trap stops the download and the builds: TERM first, and KILL after 5 seconds. At its end, each run removes its folder `<dir>/build.<token>` and its logs. A run that got KILL leaves them, and no later run removes them, because it cannot know whether they are in use. When no run is live in `<dir>`, remove `<dir>/build.*` by hand.

The script never touches a range that another run started:

*   It checks both run folders at setup, whatever the part is, and each one again immediately before the step that uses it. An existing folder is `FAIL setup`.
*   It makes a new token for each run. `range/domain/up.sh` writes it to `<dir>/domain/run/compose.env` (`SEAWALL_DOMAIN_OWNER`), and `range/up.sh` to `<dir>/run/owner` (`SEAWALL_RANGE_OWNER`).
*   The trap runs `range/domain/down.sh` and `range/down.sh` only when the file of that range holds the token.

A leg fails unless the last line is `check-integration.sh: PASS range`. Only a leg whose cases include `verify-chain` writes and uploads the two records of the range test. After a passing run, it uploads `<dir>/fixes-record/`, the checked export of the record of the fix cases of the range test, as the artifact `fixes-record`. After any run, passing or failing, such a leg uploads `<dir>/signed-plans-record/`, the helper calls of the case `signed-plans`, as the artifact `signed-plans-record`, so the lines of a failed run can be read. The legs `older-gateway` and `older` add `-older` to both names. A leg without `verify-chain` has no such folders and uploads neither of the two. A light pull request is one whose changed files are all on the light paths, for the merge queue of the `/task` skill too. `scripts/tests/test_check_integration.sh` checks the plan, the step of `ci.yml` that asks for it, the result rule, the whole pass and both steps, with a stub `gh`, a stub `range/up.sh`, `range/down.sh` and `range/domain/down.sh`, a stub `cargo` and a stub `everystate` in step 11 of `scripts/check.sh`. It also checks that a failed run prints the console log of a variant start, the parts, the lists of cases and of distributions, that the legs run every case once on each distribution, the download, the builds next to the start and their end, the wait for the sets of the job `programs`, and that the script leaves the range and the builds of another run alone. `scripts/tests/test_range_programs.sh` checks when a leg has its programs, and the steps that upload and download them. `scripts/tests/test_range_domain.sh` checks `range/domain/up.sh` and `down.sh` with a stub `docker` and a stub `cargo`. `scripts/tests/test_range_claim.sh` checks the function `claim_run` of `range/up.sh`, which makes `<dir>/run/` under the lock `<dir>/run.lock`, with a stub `mkdir` and `rm`. `scripts/tests/test_range_down.sh` checks that `range/down.sh` removes `<dir>/run/owner` last, so that a removal that is cut short leaves the token. `scripts/tests/test_range_steps.sh` checks the functions of `range/up.sh` that report the steps of a machine's start, the last output of `range/provision.sh`, its memory and its disk, on written consoles and with a stub `ps` and `du`. `scripts/tests/test_range_start.sh` checks that `range/up.sh` gives QEMU the two `loader` devices that clear what the UEFI firmware reads at a restart, and that it starts a machine without them when QEMU has no such device, with stub programs. `scripts/tests/test_range_package_lists.sh` checks `range/package-lists.sh`, which gets the package lists of the machines, with a stub `curl`, and the functions of `range/up.sh` that run it and copy the lists to a seed. `scripts/tests/test_range_apt.sh` checks the apt sources of `range/provision.sh` for each role, its one fallback to the snapshot archive, also on the second boot of a machine with a kernel of its own, the number of new tries of a download, the time limit of the plant download, its reading of the plant packages, its check of the system log and its wait for the clock, with a stub `apt-get`, `timeout`, `logger`, `journalctl` and `timedatectl`. `scripts/tests/test_range_distributions.sh` checks how `range/up.sh` reads the list of `--distribution`, which machines `--planted` starts, and that it refuses an unknown key of an image and an unknown name for `--machine`. `scripts/tests/test_range_helper.sh` checks its function `check_helper`, which refuses a helper binary that is not the one of `helper/SHA256SUMS`. The proof that a record with a line out of order fails the step `conform` is `scripts/tests/test_record_conform.sh`, which runs the real converter and `everystate conform` on the record of `docs/runs/fixes/` and on altered copies of it. `scripts/tests/test_signed_plans_conform.sh` runs them on the helper calls of `crates/record-trace/tests/fixtures/signed-plans.jsonl`, and checks that altered copies in which the replayed, the unsigned, the expired or the cancelled plan applied fail. [range/README.md](range/README.md), "The range test", says what the cases of `seawall-range-test` check: its check cases run the checks, also on the stock machines against `checks-library/expected/`, its fix cases run each fix and its reverse, and its other cases send refused inputs and signed plans to the helper.

*   Until `main` has `.github/workflows/integration.yml`, `scripts/merge.sh` requires no `integration` run, and the steps of the `/task` skill that wait for one do not apply.
*   From then on, `scripts/merge.sh` requires a passing `integration` run on the head commit, as rule 8 says.
*   The gate files are `.github/workflows/integration.yml`, `scripts/check-integration.sh` and `scripts/lib/git-env.sh` (rule 8).

The record of a leg:

For two weeks from the merge of this record, CI writes down which legs a digest of their inputs can spare. Every leg still runs every one of its cases. At the end of the two weeks, the owner reads the report and decides whether a later change turns the skipping on. Until that decision, no script, workflow, input or variable leaves out, shortens or passes a leg because of a record. `scripts/tests/test_range_record.sh` fails when the plan or a script of the range reads one.

*   The last two steps of each leg run `scripts/range-record.sh` and upload `record.json`, also after a failure. A leg that GitHub cancels, also at its time limit, leaves none. The file has the leg, its cases, the digest with the inputs behind it, the result, the event, the commit, the tree and the processor of the runner. The artifact is `range-record-<leg>-<attempt>-<digest>`, and GitHub keeps it for 30 days. The summary of the job has one line with the same values.
*   A record that cannot be made is a warning. It never fails a leg and never passes one. The two steps end after 4 minutes at most, and the time limit of each leg has 4 minutes for them. The steps need no right beyond `contents: read`, and they get no token.
*   The digest starts from every file of the commit. A file is left out only when a rule says that the leg cannot read it, so a new file that no rule names changes the digest of every leg. Each leg with machines builds the whole range test, so every file that is compiled into it counts there, also the code and the files of cases that run in another leg. The other rules are those of `xtask range-plan`, the function `spares_domain` with the build context of the domain range, and the tables of `xtask range-digest` ([crates/xtask/README.md](crates/xtask/README.md#range-digest)).
*   The digest also has the part, the cases and the distributions of the leg, the version of the runner image, all packages of the runner with their versions, and the checksum of the prepared disks. In a leg with machines, the bytes of the built helper stand for its sources, because `helper-compare` shows that its build is reproducible. Nothing shows that for the other programs, so their sources count.
*   Some inputs are not in the digest: the version of the runner image on which the job `programs` built the programs, the packages that a machine or a container gets from the archives of its distribution, the processor of the runner, the network and the time. A failure that they cause shows in the report as a leg with a proof that failed.

`scripts/range_records.py` reads the records of the last 14 days with `gh` and prints the report. A person runs it, and it changes nothing:

```sh
git fetch origin main
scripts/range_records.py --days 14
```

*   A leg has a proof when a leg with the same digest passed before it, in a run of the merge queue or in a daily run, on a commit of `main`. A leg of a pull request is never a proof, because a pull request can write any record.
*   The first list of the report is the purpose of the two weeks: each leg that has a proof and failed all the same. A flaky failure is in it as well as a real one. For each, the report says how often the same digest passed and failed on `main`. The digest of a leg that is not from `main` has the mark `unverified`, and it never counts there. A real failure in this list means that the digest misses an input.
*   The second list has the failed legs without a digest. A leg at its time limit is one of them. Read their logs by hand.
*   The rest says which legs have a proof, and their runner minutes and wall time.
*   When the merge queue takes the pass of a pull request, no leg runs there, so that commit gives no proof. The undivided legs of the daily run have other cases in one leg, so they are a proof for each other only.

## Tests

*   Before you write a test, name the fault that it finds and that no test finds today. No such fault, no new test.
*   Add a row to a table or a case to a test that is there before you write a new function.
*   Test a rule once, in the cheapest layer that can show it. The layer above gets one test that the parts are connected.
*   A fixed fault has one test that fails without the fix. A test that is there already counts.
*   Do not test a constant, a fixed text, a library, the language or code that was removed.
*   Add a range case only for what needs a real machine: systemd, sshd, sudo, nft or a restart.
*   The guard, the undo, the signature, the refusals, the record and the restart keep a test that fails when the rule is taken out. Remove one only when the pull request shows another test that fails.
*   Wait for an event, not for a time. Use no freed port, no real date and no fixed folder name.
*   A test that fails by chance gets a task the same day. Do not retry it without a word, and do not delete it.

## Development process (hard rules)

### 1. Start

Every change starts through the `/task` skill, the global task skill (`skills/task` of the skills repository), from a Macro task. Its configuration for this repository is `.agents/task.json`. In the skill, the coordinator starts a per-task runner, the program `runner.mjs` of the global task skill. The runner starts each step as a session of its own, and continues an interrupted run when it is started again. Its builder agents run the egm-lite loop, and it starts a fresh reviewer for each review. After an escalation, the coordinator still finishes the task in the manual flow of the skill. The coordinator keeps the escalations, the owner's decisions and `scripts/merge.sh`. Every run of the runner ends with a verify step before it returns `ready`: the runner reads the lines of the private `## Records` block and the `Final verdict:`, `Reviewed head:` and `Blocking issues:` lines of the records (rule 3) itself, and compares them exactly, as `scripts/merge.sh` does. Only when it cannot read them, a checker agent copies the lines for it. A line with extra text, even a trailing space, ends the run with an escalation in phase `verify`.

### 2. Task id

`<task-id>` is lower-case kebab-case, at most 40 characters.

*   It comes from the Macro task's team slug when the task has one. For example, `AID-12` gives `aid-12`.
*   Otherwise it comes from the title. Letters and digits stay, and every other run of characters becomes one `-`. The result is trimmed to 40 characters, with no leading, trailing or doubled `-`.
*   A collision suffix (`-2`, `-3`) fits within the 40 characters.
*   The branch is `task/<task-id>`. The task has no folder in the repository: its records live as rule 3 says.
*   The Macro task UUID goes only in the checklist header and the pull request body.

### 3. Records

The records of a task live outside the repository, so the repository holds the tool and not the record of how it was built. Git history keeps the records of the first tasks.

The records are private: `"records": "private"` in `.agents/task.json`. Each record is a file of the record store, the folder `records/` of the task's round folder. `node <skill folder>/scripts/records.mjs post <round folder> <file>` of the global task skill posts it there and writes its sha256 to the index of the store. A record counts only when the index holds it with its sha256. No record goes to the pull request, whose comments are for people: an answer to a question, and the owner's acceptance of a gate change (rule 8).

*   The checklist is `checklist.md` in the task's round folder, outside the worktree, which the coordinator passes to the runner. Nobody commits it. It has exactly one line `Change size: small: <reason>` or `Change size: full: <reason>`, and exactly one line `Spec review: required` for a full change or `Spec review: not required` for a small one. A change that is made full after the build is the one exception (below).
*   Each review round is one record: `## Spec review round N` or `## Diff review round N` (rule 4).
*   `## Follow-ups` records hold the P2 and P3 findings that a step left (rule 13). A later step posts a new one.
*   The `## Code review` record holds the `code-review` skill output and its triage. Only the code-review step of the runner posts it, or in the manual flow the coordinator's code-review run. A fix or the closing line goes into a new `## Code review (continued)` record. The last `Blocking issues:` line of these records, in posting order, must be `Blocking issues: none`.
*   The `## Coordinator decisions` record holds each decision of rules 15 and 17 with its `Accepted by:` line. The coordinator posts it.
*   The `## Records` block is the file `block.md` of the record store. It has seven lines, each alone on its line: `Spec review: <required|not required>`, `Spec verdict: <the last Final verdict: line of the spec rounds>` (`Spec verdict: none` when the spec review is not required), `Diff verdict: <the last Final verdict: line of the diff rounds>`, `Last reviewed head: <full sha>`, `Blocking issues: none` (`Blocking issues: pending` before the code review), `Task process: <source>@<full sha>` and `check.sh: PASS <full sha>` (rule 7). In a small change, `Diff verdict: none` and `Last reviewed head: none` stand until its one diff round, and `Blocking issues: pending` stands until the pull request can become ready (rule 7). The step that posts a round updates the block with `records.mjs block <round folder> --set "<Key>: <value>"`.
*   The `Task process:` line names the version of the task process that built the change, so review rounds, findings and time can be compared before and after each change to the process. From now on, the only form of the line is `Task process: skills@<full sha>`: `<source>` is `skills` and the sha is the commit of the installed skills checkout, as `scripts/task-process.sh` of the global task skill prints it. The runner's publish step writes the line and replaces it at each later publish. A task built by the former repository copy of the skill keeps its line of the repository form, `<repository name>@<sha>`, which `scripts/merge.sh` and `scripts/rebase-clean.sh` still accept. `scripts/rebase-clean.sh` keeps a `skills@` line as it is and skips its lookup of the repository form.

Every record is written to a file in the round folder and posted after `scripts/check-comment.sh <file>` passes. A comment on a pull request gets the same check first. That script refuses a secret that gitleaks finds, a local absolute path, an AI attribution line, and a file over 65,536 characters, GitHub's limit for a comment. A refusal posts nothing and escalates. A posted record is never edited or deleted.

A change is full when its size is 500 lines or more, or when it touches one of these:

*   a lock, or async or concurrent code;
*   stored state or its format;
*   authentication, permissions, secrets or another security rule;
*   a merge gate or a gate file;
*   a parser or a check that decides that something is clean or allowed;
*   a deployment, a migration or another remote or privileged write;
*   a public API.

An `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag above the legend line `### 🔍 Assumption Lifecycle Legend:` of the checklist also makes it full.

Three more reasons make a change full:

*   a change in `crates/helper` or `crates/protocol`;
*   a new direct dependency. A version update of one that is there already does not count;
*   a change of a merge gate: `scripts/check.sh`, `scripts/check-parts.sh`, `scripts/lib/parts.sh`, `scripts/merge.sh`, `scripts/rebase-clean.sh`, `scripts/check-comment.sh`, `scripts/setup-hooks.sh`, `.githooks/`, `.claude/hooks/`, `.claude/settings.json`, `.agents/task.json`, `.github/workflows/`, or a rule of this file on review, merge or push. Another edit of this file does not count, and neither does a version update of an action that is there already, except in a gate file (rule 8), where every change counts.

Every other change is small. A change that is full before the build needs a spec review, and a small one needs none.

What the words mean:

*   The size is the added plus the removed lines, from the merge base with `origin/main` to the head. A renamed file counts in full on both sides. Lock files and files marked `linguist-generated` do not count.
*   A lock is one that guards shared data.
*   A public API is the commands and options of the programs, the tools and answers of the gateway, the helper protocol, and every file format that a user writes or reads.
*   A new entry of the check library is a check that decides that something is clean, so it makes the change full.

The runner counts the lines once, after the build. In the manual flow, the builder writes the size in the checklist, and the coordinator counts after the build. In the one diff round of a small change (rule 15), the reviewer judges by the lists and not by lines. The count and the reviewer can make a small change full, and nothing makes a full change small.

A change that is made full after the build keeps `Spec review: not required` and `Spec verdict: none`. Its `Change size:` line becomes full. It gets no spec review afterwards, and the diff rounds check the change against the checklist.

A change in `crates/helper` or `crates/protocol` that had no spec review does not merge before a fresh reviewer has also reviewed its plan. The coordinator starts that review as a `(decision)` round, after the last capped diff round, or the last round that follows it (rules 15 and 16), has passed, and on the same head.

The checklist also holds:

*   In its header, a line `Design sections for the reviewers:` with the design sections that the change touches, and a line `AGENTS.md rules for the reviewers:` with the rules that matter for it. The reviewers read those sections and rules instead of the whole design document and this whole file.
*   When rule 18 asks for a writing audit, its record under the heading `## Writing audit`.
*   Under the `Spec review:` line, a `## Handoff` section. Each builder step updates it, in at most six lines of facts: the step done, the head, the next step and the files to read. `scripts/rebase-clean.sh` updates it after a clean rebase when `TASK_ROUND_DIR` holds the checklist. The next builder step reads it first. Reviewers skip it. It is outside the repository, so an update needs no new review round (rule 5).

### 4. Review file format

Each review round is one record (rule 3).

*   A spec round starts with the heading `## Spec review round N` and the line `Round date: <YYYY-MM-DD>`, the UTC day that the reviewer ran. A diff round starts with the heading `## Diff review round N` and the line `Reviewed head: <full sha>`, which names the commit it reviewed. Then come one blank line, the reviewer's output verbatim, a `### Triage` heading with the builder's triage, and a line `Final verdict: LGTM` or `Final verdict: findings ...` at the end.
*   The reviewer writes its output to a round file of its own. The builder copies the round file into a record file in the round folder, triages it there and posts it to the record store at once. Nobody pastes review text into a prompt.
*   The only changes to the reviewer output are to local absolute paths, which `scripts/check-comment.sh` refuses. Replace each one with a repository-relative path, or with a named placeholder in angle brackets, in backticks, for a place that was never in the repository. For example, write `<scratchpad>/...` for a temporary file and `<home>/...` for a file in the home folder. Add the backticks also where the reviewer wrote a bare path, so that Markdown does not read the placeholder as an HTML tag. Say so once, in a note as the first line under `### Triage`. The same holds for the `## Code review` record.
*   A round passes when the first line of the reviewer output is exactly `[✅ LGTM]`. That line means no P0 or P1 is open (rule 13). A passing round ends with `Final verdict: LGTM`, also when it lists P2 or P3 findings, which go to a `## Follow-ups` record (rule 13). `scripts/merge.sh` checks this verdict rule on every spec and diff round.
*   The lines `Spec review: ...`, `Reviewed head: <full sha>`, `Final verdict: ...` and `Blocking issues: none` stand alone, with nothing before or after them on the line, not even a trailing space. Only a `Final verdict: findings ...` line carries a count. `scripts/merge.sh` and the runner's verify step match these lines exactly.
*   The one diff round of a small change (rule 15) has the plain heading `## Diff review round 1`. A round outside the caps names its kind in the heading: `## Diff review round N (decision)` (rule 15), `## Diff review round N (fix-diff)` (rule 16) or `## Diff review round N (rebase)` (rule 6).
*   When the spec review runs out of rounds, the last spec round ends with `Final verdict: known risks` and holds a `### Known risks` section before that line (rule 14).
*   A `(rebase)` round that `scripts/rebase-clean.sh` posts after a clean rebase (rule 6) has no reviewer and no round file. Its output comes from the script: `[✅ LGTM]` as its first line, then the four shas, the last reviewed head, the commit pairs of the range-diff and a line that the script checked the clean claim. Its `### Triage` is "None: a scripted clean rebase.", and `Final verdict: LGTM` ends it.

### 5. No change after the last diff review

Any commit after the last diff-review round needs a new diff-review round: `Last reviewed head:` in the `## Records` block must be the pull request head. Records are not commits, so a records change needs no new round. Code-review fixes get the round of rule 16.

### 6. Updating from main

Rebase the task branch on `origin/main`. Never merge `main` into it.

*   After the rebase, run a new diff-review round, `## Diff review round N (rebase)`, with a new `Reviewed head:`.
*   The rebase is clean when it stopped on no conflict and `git range-diff --creation-factor=100 <old base>..<old head> <new base>..<new head>` pairs every task commit and shows no changed added or removed line and no changed file header line. `git range-diff` leaves merge commits out, so neither range has one. Changed hunk headers and context lines are allowed. Save the old head and the old base (`git merge-base HEAD origin/main`) before the fetch.
*   A clean rebase also needs reviewed code before it: `Last reviewed head:` in the `## Records` block is the old head. Check this before the fetch. Unreviewed commits pair as unchanged in the range-diff, so the builder does not rebase a branch that carries them. It escalates to the coordinator as in rule 15, whether `origin/main` moved or not. The review it owes is a capped diff round while the cap of rule 15 allows one, otherwise a decision round, never a `(rebase)` round. In a small change, after its one diff round, it is the `(fix-diff)` round of rule 16.
*   In a small change, nobody rebases the branch before its one diff round, or the last round that follows it (rules 15 and 16), has passed. The runner looks at `main` only after that round. A clean rebase then goes through `scripts/rebase-clean.sh`, and after a conflict a builder rebases and a `(rebase)` round reviews the whole difference.
*   A script checks the clean claim first: `scripts/rebase-clean.sh <task-id> [--onto <commit>] [--round <n>]`, run from the root of the task worktree as the copy on `origin/main`, as for `scripts/merge.sh` in rule 8 (`git fetch origin main`, `git show origin/main:scripts/rebase-clean.sh` to a temporary file outside the worktree, then `bash <file> <task-id>`). It refuses a dirty tree. It runs with `TASK_RECORDS`, `TASK_ROUND_DIR` and `TASK_SKILL_DIR`, as `scripts/merge.sh` does (rule 8). Before it fetches, it reads the whole record store with `records.mjs show` and checks the reviewed code: `Last reviewed head:` of the private block must be the old head. Then it rebases (`git rebase origin/main`, or `git rebase --onto origin/main <commit>` for a branch that carries squash-merged commits of another task, whose last commit is then the old base). The `--onto` form serves a branch that already carries another task's commits, from before rule 12 forbade it or by a coordinator decision. A new task never starts that way (rule 12). Next, it checks the range-diff with the patterns of the runner's rebase step and the commit counts of both ranges. The round lists the commits that an `--onto` rebase drops. When the rebase is clean, it makes no commit. It runs `scripts/check.sh` on the rebased head, writes the `## Diff review round N (rebase)` record (rule 4) with the rebased head as its `Reviewed head:`, runs `scripts/check-comment.sh` on it, pushes with `--force-with-lease`, posts the round with `records.mjs post` and sets `Diff verdict:`, `Last reviewed head:` and `check.sh: PASS` with `records.mjs block`. It changes nothing on the pull request but the head, and it keeps the `Task process:` line as it is. The push comes before the post, so the round never names a head that is not on GitHub. It then updates `## Handoff` in `$TASK_ROUND_DIR/checklist.md` when that file exists. The round number is the number of `## Diff review round ` records plus one, and a `--round` with another number is refused. The range-diff file and the check log go to `TASK_ROUND_DIR`, or else `TMPDIR`, never into a record. The last line is `rebase-clean: PASS <head>` (exit 0), `rebase-clean: UP-TO-DATE <head>` when `origin/main` is already an ancestor (exit 0, no round), `rebase-clean: NOT-CLEAN unreviewed`, `conflict` or `range-diff` (exit 2), `rebase-clean: CHECK-FAIL <step>` (exit 3) or `rebase-clean: ERROR <what>` (exit 1). `ERROR mode` means an unknown records mode or a missing variable, and `ERROR store` a record store that cannot be read. Both come before the fetch. After `NOT-CLEAN`, `CHECK-FAIL` and `ERROR push`, the worktree is back at the old head and nothing is pushed. `ERROR records` means that the round was refused or not posted, and `ERROR pr-body` that the block was not updated after the push. The header of the script gives the commands that repair the store. The header also says what the script does in the mode `pull-request`, which no task uses now. A `NOT-CLEAN` or `CHECK-FAIL` rebase then gets the reviewer round below. A fix after a check failure needs a real review round.
*   After a clean rebase that a reviewer checks, the round reviews the range-diff and the new `Reviewed head:` only. The builder writes the range-diff to a file and gives the reviewer the file and the four shas. The new head in the range-diff must be the reviewed head, so a commit after the rebase, such as a fix for a failed `scripts/check.sh`, makes the rebase not clean. The builder also gives the last `Reviewed head:`. The reviewer checks the clean claim and raises a `[P1]` when the rebase was not clean, the two heads differ, or the old head holds unreviewed code.
*   After any other rebase (a conflict, a task commit that changed beyond context, a commit after the rebase, or a range-diff file other than the one the round asked for), the round reviews the whole task diff against the new base.
*   `scripts/merge.sh` accepts the round: it has its `Reviewed head:` line, and that line is the pull request head. A round that `scripts/rebase-clean.sh` wrote also lets the old head's passing `integration` run carry to the new head (rule 8).
*   This round does not count toward the cap of rule 15. The builder escalates a P0 or P1 from this round as in rule 15.
*   With GitHub's merge queue on `main` (rule 8), the queue tests each pull request's squash on top of `main` and the pull requests ahead of it. So two rebases of the ledger queue of the global task skill are not needed there: the catch-up rebase that only catches up with `main` right before a merge, and the batch rebase of the other ready tasks after each merge. A ready task is rebased for three reasons only: a conflict, with `main` or with a pull request ahead of it in the queue, a gate file that `main` changed after the branch started (rule 8 refuses until then), and a change of `scripts/merge.sh` on `main` after the branch started. A pull request that the queue dropped for a failed check needs a fix, not a rebase. The same three reasons hold for the last rebase step of the runner: a branch that is only behind `main` is not rebased.

### 7. Pull requests

The pull request body is a normal description for a reader who does not know the task: what changed, why, how it was tested and its known limits.

*   It has no review round, no finding and no line of the `## Records` block. `scripts/merge.sh` refuses a body with a line of that block, or with the heading of the block or of a record (rule 3), such as `## Follow-ups`. Another heading, such as `## Follow-up`, passes.
*   When a gate file differs from `main` (rule 8), the body also has a `## Gate changes` section that names each changed gate file in backticks.

The private `## Records` block (rule 3) has the `scripts/check.sh` result line for the head commit, run on a clean tree. That line is the last line of the output, exactly `check.sh: PASS <full sha>`, with no bullet, backticks or prefix. `scripts/merge.sh` matches it exactly. Update it after every push.

A task pull request opens as a draft (`gh pr create --draft`), because it opens before the code review runs. The step that records `Blocking issues: none` in the block and pushes marks it ready with `gh pr ready <pr-number>` as its last action, after the PASS line for the pushed head is in the block. In a small change, the pull request becomes ready only after its one diff round, or the last round that follows it (rules 15 and 16), has passed. When the one diff round made the change full, the pull request becomes ready only after the second code review, and `Blocking issues:` stays `pending` until then.

### 8. Merging

Merge only with `scripts/merge.sh <pr-number>`, and run the copy that is on `main`:

```sh
git fetch origin main
if git cat-file -e origin/main:scripts/merge.sh 2>/dev/null; then
  f="$(mktemp "${TMPDIR:-/tmp}/merge-from-main.XXXXXX")"
  git show origin/main:scripts/merge.sh >"$f"
  TASK_RECORDS=private TASK_ROUND_DIR=<round folder> TASK_SKILL_DIR=<skill folder> bash "$f" <pr-number>
  rm -f "$f"
else
  # only before main has merge.sh
  TASK_RECORDS=private TASK_ROUND_DIR=<round folder> TASK_SKILL_DIR=<skill folder> scripts/merge.sh <pr-number>
fi
```

Both folders are absolute paths. Without `TASK_RECORDS`, the script takes the mode `pull-request`, so it refuses a private task. The list that follows describes the mode `private`, and the comments of the script describe the other one.

Running the copy on `main` stops a pull request from changing the gate that judges it. The `integration` check cannot work that way: on a pull request it runs the pull request's own copy of `.github/workflows/integration.yml`, `scripts/check-integration.sh` and `scripts/lib/git-env.sh`. These three files are the gate files. So a change to a gate file needs the owner's approval, as the last item below says. `scripts/merge.sh` refuses, and prints why, unless all of these hold:

*   The pull request is open, and the fetched branch head is its head commit.
*   The pull request is not a draft.
*   The branch is `task/<task-id>`, and the base is `main`.
*   `records.mjs check` of the global task skill accepts the record store for the head commit, and each record still has the sha256 of the index when `scripts/merge.sh` reads it. So a record that is missing, cut off or changed refuses. The items below on the records are checked again by `scripts/merge.sh` itself.
*   The private block has the clean PASS line for the head commit, and the pull request body holds no line of the block and no heading of a record (rule 7).
*   The `## Records` block has exactly one `Spec review:` line. When it says required, `Spec verdict:` is `Final verdict: LGTM` or `Final verdict: known risks` and equals the last `Final verdict:` line of the last spec round, which for known risks has a `### Known risks` section.
*   `Diff verdict:` is `Final verdict: LGTM` and equals the last `Final verdict:` line of the last diff round. That round's `Reviewed head:` equals `Last reviewed head:`, which is the head commit (rule 5).
*   In every spec and diff round, the first line of the reviewer output is `[✅ LGTM]` exactly when the round ends with `Final verdict: LGTM` (rule 4).
*   The last `Blocking issues:` line of the code review records is `Blocking issues: none`, and so is the block's line.
*   The block has exactly one `Task process:` line, and it matches `^Task process: [a-z0-9._-]+@[0-9a-f]{40}$`. `<source>` is the name of this repository, from the pull request URL, or `skills`, and any other source refuses. When `<source>` is the name of this repository, the sha is a commit on `main` (rule 3).
*   Of the comments on the pull request, only the owner's acceptance of a gate change is read, as the last item says. Every other comment is ignored.
*   Once `main` has `.github/workflows/integration.yml`, the newest `integration` run on the head commit passed, or the run carries across a clean rebase, as the paragraph after this list says. One gap remains: when a second run of the same workflow and event is queued on the head commit and has no job `plan` and no `range (...)` job yet, `gh` drops it, and `scripts/merge.sh` judges the older run of the same commit.
*   When a gate file at the head differs from `main`, the pull request body has one `## Gate changes` section that names each changed gate file in backticks. A line inside a fenced code block does not count, and a body that ends inside a fenced code block refuses. A deleted or renamed gate file counts as changed. So does a gate file that `main` changed after the branch started, until the branch is rebased (rule 6). The owner has also posted a comment whose whole body is `Accepted by: owner <full sha>`, never edited, whose author has the `admin` permission, and whose gate diff at that sha equals the gate diff at the head: `git diff --no-renames <merge base> <sha> -- <gate files> | git patch-id --verbatim` gives the same id. A clean rebase keeps the acceptance, and a later change to a gate file, whitespace included, needs a new one.

A passing `integration` run carries across a clean rebase that `scripts/rebase-clean.sh` checked. When the head has no `integration` run, or its newest run is queued, running or cancelled, and no `range (...)` job of it has failed, `scripts/merge.sh` tries the carry. It trusts no text: the round only names the commits, and the script checks them itself.

*   The last diff round is a `## Diff review round N (rebase)` that `scripts/rebase-clean.sh` posted, with `[✅ LGTM]`, its line `scripts/rebase-clean.sh checked the clean claim`, and one `Old base:`, `Old head:`, `New base:` and `New head:` line each. The new head is the round's `Reviewed head:` and the head commit (rule 5). For a chain, the earlier link is the `(rebase)` round whose `New head:` is the old head.
*   The script fetches the old head and the old base from `origin` when the clone lacks them. The old base is on `main`, so a round of `--onto` does not carry. The new base is the merge base of the new head and `main`.
*   It recomputes the clean claim of rule 6 with the patterns of `scripts/rebase-clean.sh`. The range-diff from the old base to the old head against the new base to the new head pairs every task commit, with no changed added or removed line and no changed file header line. Both ranges have the same number of commits, and neither has a merge commit.
*   The gate files are the same at the old head and the head. A gate file that `main` or the task changed since the old head needs the head's own run.
*   The newest run of `.github/workflows/integration.yml` of each event on the old head, from `gh api`, passed. When the old head has no run, or its run is queued, running or cancelled, the old head can itself be the result of a clean rebase. The script then follows that chain back, at most 10 clean rebases.

The job `integration` starts only after every leg of the job `range` has ended, so the script also reads the jobs of each run that has not finished or was cancelled, and those of the newest attempt when a run was started again:

*   A run with a `range (...)` job that ended with another conclusion than `success`, `cancelled` or `skipped` counts as failed, also while the run is not finished. On the head it refuses the merge, also when an older run on the head passed. A job that GitHub ended as `cancelled`, such as at its time limit, does not count as failed by itself. The conclusion of the finished run then decides.
*   When a newer run on the head has not ended its job `integration`, the success of an older run does not count, and the script tries the carry.
*   The job `integration` also runs, and fails, after a push cancelled the run. When GitHub gives the run the conclusion `cancelled` and no `range (...)` job failed, the run counts as cancelled.
*   A run that has its job `plan` and no `range (...)` job yet counts as a run that has not ended its job `integration`.
*   A run with neither, from before the split into legs, counts by its own status and conclusion.
*   A list of runs or jobs that cannot be read refuses the merge.

A finished run on the head that did not pass, a failed run on an old head, or any failed check ends the carry. The script then prints `integration: no carry: <reason>` and refuses with the same line as before. It prints `integration: SUCCESS on <head>` for a head with its own passing run, and `integration: SUCCESS on <old head>, carried across clean rebase <old head>..<new head>` for each carried rebase, from the head back. An old head that was never pushed has no run, so push the branch before a scripted rebase. A rebase that a reviewer round checked, after a conflict or a changed commit, needs its own run.

The workflow has a carry of its own, in its job `plan` ("The integration check"). It makes the head's own run pass within minutes after a clean rebase, so that the required check does not wait for the range. The carry of `scripts/merge.sh` serves the time before that run has ended, and a chain of several rebases.

The carried run tested the task on an older `main`. The `merge_group` run in GitHub's merge queue is the safety net, because it never carries and never selects: it runs every case on the merged tree, on the commit that `main` moves to, or takes a pass of every case on that same tree ("A whole pass"). The workflow `integration` has no run on `main`. So the queue runs on the merge commit say whether `main` is green. `scripts/merge.sh` reads the one of `integration.yml` after the merge. `scripts/main-green.mjs` of the global task skill reads those of `ci.yml` and `integration.yml`, and the coordinator runs it in the main checkout:

*   Before a heavy merge: `node <skill folder>/scripts/main-green.mjs --full daily.yml`.
*   After a merge: `node <skill folder>/scripts/main-green.mjs --commit <merge commit>`.
*   Both get `--optional 'helper-build (macos)'` only when GitHub cancelled that job, such as when no macOS machine came. A failed macOS build counts, and `helper-compare` is never optional.

A failed queue run on a merge commit counts as a red `main`. The coordinator opens a fix task at once. No heavy pull request joins GitHub's merge queue or merges until a fix has merged with a passing queue run. The one exception is the fix itself.

Without GitHub's merge queue, nothing runs the cases that a pull request left out. So `scripts/merge.sh` then refuses, also with `--dry-run`, unless the run that counts, on the head or on the old head of a carry, has the job `every case passed on <tree>` or `no range: light`. The line is `REFUSE: main has no merge queue, and the integration run <run id> ...`. `gh run rerun <run id>` plans again, and without the queue it runs every case. A run from before the job `passed` existed needs a rebase instead, because a rerun uses its old workflow.

Without GitHub's merge queue, nothing tests a carried head on the new `main` either. After such a direct merge, the coordinator starts the daily run by hand with `gh workflow run daily.yml --ref main` and waits for it. When it fails, the same rule applies.

Only the owner posts the `Accepted by: owner <full sha>` comment, with one command: `gh pr comment <pr-number> --body "Accepted by: owner <full sha>"`. The builder writes the `## Gate changes` section with the changed files, but the coordinator and the builder never post that comment. The `admin` check only stops other collaborators: the coordinator and the builder agents post through the same `gh` login as the owner, so `scripts/merge.sh` cannot tell who wrote it. An update of the CI actions also changes `.github/workflows/integration.yml`, so it needs this approval too.

The rule covers only the gate files. The integration run also takes the code under test from the pull request: the test files and the Cargo manifests. A change to them can weaken the check too. That is a known gap, and the diff review and the code review cover it. The rules that pick the parts, `crates/xtask/src/range_plan.rs`, are outside the gate files too. A wrong rule can leave a case out on a pull request, but not in GitHub's merge queue, which asks no rule. A change to the rules themselves runs every part but `domain`.

When every check holds, `scripts/merge.sh` asks GitHub whether `main` has GitHub's merge queue. When it cannot tell, it refuses with `REFUSE: cannot tell whether main has a merge queue`. With GitHub's merge queue, it also reads whether the repository allows auto-merge, because `gh pr merge` joins GitHub's merge queue through auto-merge. When the repository does not allow it, the script refuses with `REFUSE: auto-merge is off ...`, and when the answer lacks the setting, with `REFUSE: cannot tell whether auto-merge is allowed`. Both refusals come before `gh pr merge`, also with `--dry-run`. Then it merges in one of two ways:

*   Without GitHub's merge queue, it merges directly with a squash: `gh pr merge <pr-number> --squash --match-head-commit <head>`.
*   With GitHub's merge queue, it adds the pull request to the queue: `gh pr merge <pr-number> --match-head-commit <head>`, with no merge method, because the queue sets it. When required checks are still pending, GitHub turns on auto-merge, and the pull request joins the queue once they pass. The script prints `merge.sh: PR #<n> added to the merge queue` and waits until the pull request is merged. It reads the pull request every 30 seconds, for up to two hours (`MERGE_SH_QUEUE_POLL` and `MERGE_SH_QUEUE_WAIT`, in seconds). That covers the head's own run, the queue, and a second build there after the queue dropped a pull request ahead. While the pull request is on auto-merge and not in the queue, the script also reads the head's own `integration` run. When that run failed or was cancelled, the script turns auto-merge off and stops. When the wait ends while the pull request is still on auto-merge, the script turns auto-merge off too.

The queue path relies on these settings, which the owner sets: "Allow auto-merge" on the repository, and for GitHub's merge queue the squash merge method, a build concurrency of three, a group size of one, and the checks `check` and `integration` required. So a pull request whose range failed in the queue does not merge. The check `helper-sums` of `ci.yml` blocks a merge once the owner adds it to the required checks of `main`. It is the Linux half of the helper checks and does not wait for macOS. `helper-build (macos)` and `helper-compare` never become required. So the queue tests up to three pull requests at once, each on top of the ones ahead of it, and merges them one by one.

After the merge, `scripts/merge.sh` compares the merged tree with the checked tree. On the queue path, `main` can move while the pull request waits, and GitHub's merge queue tests the squash on top of the new `main`. So when the trees differ there, the script also accepts a merge commit that has a successful `check` run of `.github/workflows/ci.yml` with the event `merge_group` on that same commit. GitHub's merge queue moves `main` to the commit that its required checks tested, so that run is `scripts/check.sh` on the merged tree. The script then prints `merge.sh: merged tree checked by the merge queue (run <id>)`.

On the queue path, the script then reads the newest `merge_group` run of `.github/workflows/integration.yml` on the merge commit. `main` requires the check `integration`, so that run has normally ended. If the owner takes the requirement away, GitHub merges before the run has ended. So the script waits for an unfinished run, again for up to two hours (`MERGE_SH_QUEUE_WAIT`). It gives up after 5 reads in a row that find no run or cannot be read. It prints `integration: SUCCESS in the merge queue on <commit>` when the run passed.

These lines end a run without a merge that holds, or after a merge that the range did not pass:

*   `ERROR: ... the merged tree differs`: `main` had commits that the branch did not have, and no run of `scripts/check.sh` checked the merged tree. Run `scripts/check.sh` on the new `main` and escalate to the owner.
*   `ERROR: gh pr merge failed` or `ERROR: merge not confirmed`: it is not known whether the merge happened.
*   `ERROR: PR #<n> left the merge queue without a merge`: the pull request is open and out of GitHub's merge queue with no auto-merge request in two reads in a row, or it was closed.
*   `ERROR: merge queue wait timed out for PR #<n> after <seconds> seconds`: the two hours ran out. When the pull request was on auto-merge and not in the queue, the line ends with `auto-merge is off` or `auto-merge is still on`, as for the next line.
*   `ERROR: the integration run of PR #<n> failed on <head> before the merge queue took it, auto-merge is off`: the pull request is open and needs a fix. With `was cancelled` in place of `failed`, the run needs a new start and no fix: `gh run rerun <run id>`. When the line ends with `auto-merge is still on`, the call that turns it off failed. The coordinator then turns it off by hand before any push, because GitHub can otherwise merge a later push whose records nobody checked.
*   `ERROR: PR #<n> is merged, but the integration run of the merge queue on <commit> is <state>`: the merge stands. `failure` is a red `main`, as described above. For `cancelled`, `unfinished`, `missing` or `unreadable`, read the run on that commit, and treat it as failed until it has passed.

After an `ERROR:` line, the coordinator never runs `scripts/merge.sh` again for the same attempt. It confirms the merge as the merge section of the global task skill says. After a timeout or a drop error, the pull request can still be in GitHub's merge queue or on auto-merge, so the coordinator repeats the confirmation until the state is `MERGED` or the pull request is out of GitHub's merge queue with no auto-merge request. Only then does a dropped pull request go back to the ledger queue for a new attempt, after a rebase when one of the three reasons of rule 6 holds.

Never run `gh pr merge` directly, also not to add a pull request to GitHub's merge queue.

Ready tasks that conflict neither with `main` nor with each other join GitHub's merge queue together, up to three, the oldest ready task first. `git merge-tree --write-tree` shows a conflict between two branches with exit 1. This replaces the order of one task at a time in the global task skill. Each `scripts/merge.sh` runs from the worktree of its own task, because it reads `FETCH_HEAD`, which each worktree has for itself. A ready task is rebased only for the three reasons of rule 6. No task joins ahead of a task whose `integration` run is still going, unless `scripts/merge.sh --dry-run` accepts that task through the carry. A pull request that changes a gate file joins GitHub's merge queue last, and no other pull request joins until it has merged. `scripts/merge.sh` compares the gate files with `main` when a pull request joins. That can be before the gate change ahead has merged, so a pull request that joins behind it can merge with an `integration` run of the old gate files.

Without GitHub's merge queue, the coordinator merges the ready tasks one at a time, the oldest first, with the same wait for a running `integration` run. After each merge, it rebases every other ready task (rule 6).

### 9. Pushing

Never run `git push --no-verify`. Never push to `main`. Never change `core.hooksPath` except through `scripts/setup-hooks.sh`.

The pre-push hook refuses these pushes:

*   A push to `main`
*   A push of anything but a clean `HEAD`
*   A push for which `scripts/check.sh` does not give a clean PASS

### 10. No AI attribution

Never attribute work to an AI tool. This covers commits, pull request titles and bodies, review comments, issue comments, changelogs, code comments and documentation. Never add a `Co-Authored-By` trailer for a tool.

### 11. Commits

Commits use Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`). The commit identity is `user.email` `144428646+filipeaaoliveira@users.noreply.github.com`. If `git config user.email` shows another address, set it with `git config --local`.

### 12. Small tasks

A task is one coherent change of a few files. When a Macro task is bigger, the coordinator splits it into smaller Macro tasks before it starts any of them.

A task starts only when every task that it depends on has merged to `main`. A builder never bases its branch on another task's branch, and never merges or cherry-picks from it. When the task needs code that has not merged, the builder changes nothing and escalates with the reason `dependency not merged: <task or branch>`.

### 13. Only P0 and P1 block

Reviewers tag findings `[P0]` (blocker), `[P1]` (defect), `[P2]` (polish) or `[P3]` (nit).

*   When no P0 or P1 is open, the reviewer answers with `[✅ LGTM]` as its first line. It lists any P2 or P3 findings after that line.
*   The builder posts P2 and P3 findings in a `## Follow-ups` record (rule 3). It fixes one only when the fix is trivial and clearly right. In the one diff round of a small change, it fixes none (rule 15).
*   The coordinator collects the follow-ups that matter from those records into one follow-up Macro task.

### 14. Spec review: at most 2 rounds

Only a full change has a spec review (rule 3), and round 2 runs only when round 1 has a P0 or P1.

When a P0 or P1 is still open after round 2, the builder records it in the checklist, under a `## Known risks` heading above the legend line, and in a `### Known risks` section of the last spec round. The builder ends that round with `Final verdict: known risks` and implements. The diff reviewer still checks each known risk against the code and raises it at its real severity.

### 15. Diff review: at most 3 rounds

In a full change, the diff rounds come before the pull request opens, and the code review follows. In a small change, the pull request opens after the build. The code review and its fixes come first, then one diff round reviews the whole change on the final head, also when the code review found nothing. A P0 or P1 in that round escalates when the change stays small, and a P2 or P3 becomes a follow-up only. When its reviewer makes the change full, it counts as the first of the three rounds, the builder fixes its P0 and P1, and a second code review follows after the last one.

When a P0 or P1 is still open after round 3, the builder stops and escalates to the coordinator. The coordinator decides, or brings the finding to the owner. Each decision has one path:

*   Contest: the finding goes into the `## Coordinator decisions` record, with the evidence and an `Accepted by:` line (rule 17). One decision round follows.
*   Approve a fix: the builder makes that fix. One decision round follows, or in a small change the `(fix-diff)` round of rule 16.
*   Stop: the coordinator closes the pull request and splits or drops the Macro task.

A P0 or P1 in the decision round goes to the owner. A `(decision)` round runs only when a `## Coordinator decisions` record has an entry for it with `Accepted by: coordinator` or `Accepted by: owner`. The review of a plan that rule 3 asks for after the build is such a round, with an entry too.

### 16. One fix-diff review after the code review

In a full change, the code-review fixes get one diff-review round whose input is `git diff <last reviewed head>`, the fixes only. It does not count toward the cap of rule 15. The builder escalates a P0 or P1 from this round as in rule 15.

In a small change, the one round of rule 15 reviews them with the rest. In a small change, a commit after the one round gets a `(fix-diff)` round over that commit in the same way, also when the coordinator approved the fix. The reviewer of that round also judges the commit by the lists of rule 3. When it makes the change full, the builder escalates to the coordinator.

A second code review of the same head runs in two cases only: a full change whose first review found nothing at all, or a first review with no important finding that was denied a read that it needed. The code review that follows when the one diff round makes a small change full does not count here. It always runs, also on the same head, and its record is `## Code review (continued)`.

*   An important finding has the severity `important` or no severity, or is a nit whose triage says "treated as important".
*   A denied read means that the permissions refused the read of a file of the repository, the skill or the round folder that the review needed. A page or a service that it did not reach does not count.

### 17. Contested findings are not raised again

The builder can contest a finding with evidence in the triage of its round.

*   The builder records a contested P2 or P3 alone.
*   A contested P0 or P1 counts as recorded only with a line `Accepted by: coordinator` or `Accepted by: owner` in a `## Coordinator decisions` record. Without that line, a reviewer can raise it again.
*   Every reviewer prompt says that recorded contested findings are not raised again.

### 18. Documentation is part of the change

A task that changes behavior updates, in the same pull request, every document that describes it. These documents include the design document, `README.md`, this file, runbooks and skills.

*   Documentation follows the better-writing, no-ai-slop and humanizer skills.
*   A change that adds or edits a user-facing document runs a writing audit on each changed document before the diff review. The audit runs the three skills in full, in this order: better-writing, no-ai-slop (detect mode first, then edit) and humanizer. The fixes of each skill go in before the next skill runs.
*   A user-facing document is every Markdown file outside `docs/designs/`, `.claude/` and `AGENTS.md`. Examples are `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `helper/install.md`, `range/README.md` and `docs/evidence-schema.md`.
*   The audit changes wording only. Every fact, command, path, version and link stays as it is.
*   The checklist records the audit under the heading `## Writing audit`. For each changed document and each skill, the record holds the findings and what changed, or "no finding". A later edit of an audited document updates its entry.
*   `scripts/check_docs.py` checks the rules that a script can check.
*   A README bullet says what a source file is for, with no count and no list of facts, checks or steps that the code or a table already holds. Whether a part is built stands in a Status column, and a part that no Status column covers is marked once "not built yet". The files of `ONE_SENTENCE` in `scripts/check_docs.py` have one sentence per line, and a table row stays on one line.
*   Design documents keep the section headings of the EGM design template, because the EGM review skills look for them by name.

This rule keeps the documents current in each change. Once per group of Macro tasks that the owner names, the coordinator also checks them all for drift. When every task of the group has merged and its Macro report is done, as that section defines it, it runs the egm `egm-drift-report` skill once. It files every real contradiction into one follow-up Macro task. The tasks of the next group start only after that task exists. The "Group close" section of the global task skill gives the procedure.

### 19. Security fixes

A fix for a vulnerability in this repository's own code that is not yet public never starts as a task here, because its pull request is public before the fix is released. Report it to the owner as [SECURITY.md](SECURITY.md) says, and wait for the owner's decision. A dependency update that fixes a published vulnerability in a third-party package is public already, so it runs as a normal task here, as rule 20 says.

### 20. Newest versions

Every direct dependency that a change adds or updates uses its newest stable release on the day of the change. That covers Rust crates, CI actions, container and virtual machine images, command-line tools and the Rust toolchain, and dev-only dependencies too. A direct dependency is one that this repository names: in a `Cargo.toml`, a workflow, an image reference or a tool pin. An indirect dependency, which Cargo resolves for another crate, is outside the rule, unless the change pins it directly.

*   A stable release is a final release. Alphas, betas, release candidates, previews, and nightly or development builds do not count. When a project names long-term support (LTS) lines, its newest LTS line is its newest stable release.
*   For a Rust crate that a `Cargo.toml` names, its own version in `Cargo.lock` is the newest release. An image or a CI action that is pinned by digest or by commit sha keeps that form, with the digest or sha of the newest release.
*   The target distributions of the design are a design decision and not a pin under this rule. [docs/designs/check_library.md](docs/designs/check_library.md), "Decisions", names them.
*   An npm package of the page (`web/package.json`) has one exception: a release that a change adds or updates is at least 7 days old, unless it closes a weakness. So the newest release for the page is the newest stable one of that age. The first pins, all but `playwright-core`, are outside the exception: they are the newest releases of 2026-12-24, as the accepted design of the page names them.
*   A version held back below the newest release needs a reason in the design document, next to the pin, that names the release it waits for.

The builder checks the newest release on the day of the change, at the package registry or on the project's release page. A pin is judged against the newest stable release on the day of the first review round that sees it, spec or diff. A diff-review round is dated by the commit date of its `Reviewed head:`, and a spec-review round, which has none, by its `Round date:` line. A release that comes out after that round is a `[P2]` follow-up, never a `[P1]`. A reviewer raises a direct dependency that the change adds or updates as a `[P1]` when it is below its newest stable release with no recorded reason. A pin that the change leaves alone is not raised.

## Lessons from earlier repositories

Other repositories of the owner use this process. These rules come from problems found there:

*   Pass diffs to reviewers as files: `git diff <base> > FILE`. A reviewer reads the whole diff from the file.
*   In a test that runs `git`, clear every `GIT_*` environment variable first. Inside a pre-push hook, those variables point at the real repository.
*   Create worktrees with `--no-track`, so task branches do not track `main`.
*   Keep tests away from real user data, real servers, SSH keys of the user and virtual machines outside their own names. Use temporary folders.

Subagents cannot start their own subagents. The per-task runner is a program, `runner.mjs`, not a subagent, so it starts every reviewer, each as a session of its own. After a runner escalates, the task goes on in the manual flow of the global task skill, where the coordinator starts them.

## Enforcement

*   `.githooks/pre-push` runs `scripts/check.sh` (rule 9).
*   GitHub does not check the records, because they are private (rule 3). Only `scripts/merge.sh` does, on the computer that holds the round folder. So the guard hook below and rule 8 are all that stop a merge that does not go through `scripts/merge.sh`.
*   A change to a workflow with a write token, `release.yml`, `advisory-feeds.yml` or `drift.yml`, waits for the owner's acceptance, as for a gate file.
*   `scripts/merge.sh` checks the items in rule 8, the verdict rule of rule 4 on every round among them. It does not check the change size or the plan review of a helper change (rule 3), count review rounds, read `## Follow-ups` records or examine how the branch was updated, apart from the range-diff and the commit counts of a scripted `(rebase)` round and the rule 5 check after the round, which the carry of rule 8 recomputes. The reviewed code of the old head stays a check of the review rounds (rule 6). The coordinator makes sure that those hold.
*   `.claude/settings.json` runs `.claude/hooks/guard-bash.sh` before every shell command that an agent runs. It is not yet known whether that covers the sessions that the global task skill's runner starts, such as its builder steps, which push and open pull requests. The first real run of the runner settles it. The pre-push hook and `scripts/merge.sh` hold either way.

The guard hook denies these commands:

*   `git push --no-verify`, and `git push` to `main`
*   `git config` commands that set or unset `core.hooksPath`
*   `gh pr merge`, and `gh api` calls that merge a pull request

The hook looks only at commands whose command word is `git` or `gh`. A command wrapped in `bash -c` or in a script gets past it, so it catches mistakes only.
