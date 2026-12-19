# Checklist: Switch to the Rust helper (CL0 task 8)

Macro task: 01a28b86-d6a2-7569-9264-a8e95e88bd86
Task id: test-2362
Branch: task/test-2362
Review baseline: 80ff5fd31f419c9f96f6b4b6efe8bdf675193358
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, DOC1, AN1), "Order and dependencies", "Shared interfaces and where they are first defined", "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": `sums.rs`, the gate, "macOS and A6" and "The range seed", "Tasks." task 8, and tasks 9 to 12 for what this task leaves to them), "What changes from the first slice" (the helper checksum row), "The Rust helper" ("Same interface", "`helper/SHA256SUMS`", "The gate", "Rebuild and compare"), "Threat model" (the last paragraph), "Risks and Mitigations" (the helper change row), [check-library-answers.md](../../check-library-answers.md) "A6", [seawall.md](../../designs/seawall.md) "The helper", "Closed lists", "2. `helper/` (M0)" and "Verification Plan" (the helper line)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Before you begin" (the toolchain line, where this task adds the musl targets and the A6 branch), "Build and test" (steps 6, 9 and 10, and the change is heavy for the integration check), rule 3 (Records), rule 8 (no gate file changes: `scripts/check-integration.sh`, `integration.yml` and `scripts/lib/git-env.sh` stay as they are), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M3-D, TEST-2358, CL0 task 4, and M3-G, TEST-2361, CL0 task 7, are on `main` at 80ff5fd), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: the task adds no dependency)

## Goal

Switch the tool and the range from the shell helper `helper/seawall-helper` to the Rust binary of `crates/helper`, as CL0 task 8 of the design gives it. The gateway and the executor take the expected checksums from `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` through `protocol::sums::HelperSums`, embedded with `include_str!`, instead of the SHA-256 of the shell script embedded with `include_bytes!`. `scripts/check.sh` builds and checks the helper with `cargo run --locked -p xtask -- helper-build --check`. `range/up.sh` builds the amd64 helper, checks it against the amd64 line and installs it through the cloud-init seed. The shell helper and its shell tests are deleted, and the documents say that the helper is a Rust binary. The helper itself does not change: its 7 facts, 3 step types, modes, arguments and exit codes stay as tasks 5 and 6 left them, and `helper/SHA256SUMS` keeps its two lines.

## Dependency

M3-D (TEST-2358, CL0 task 4) merged as 4b9e8e9, and M3-G (TEST-2361, CL0 task 7) merged as 80ff5fd, the review baseline. The branch starts at 80ff5fd with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **`expected_helper_checksums()`.** `crates/gateway/src/scope.rs`: `pub fn expected_helper_checksums() -> &'static HelperSums`, parsed once (`OnceLock`) from `include_str!("../../../helper/SHA256SUMS")` and `include_str!("../../../helper/SHA256SUMS.previous")` with `HelperSums::parse`. A file that does not parse is a build defect: the function panics with the `SumsError`, and a unit test in `scope.rs` parses the embedded files, so `scripts/check.sh` fails before such a gateway ships. `expected_helper_checksum()` and the static `HELPER` are deleted. The gateway's `sha2` serves only `HELPER` and the test server's checksum, so it goes, and so does the executor's `sha2` dev-dependency, whose only use is the SHA-256 of the shell helper in `executor_tests.rs`. Both leave in one `Cargo.lock` change (HS1: `helper/SHA256SUMS` is written again, with the same bytes).
*   **The gate in the gateway.** One pure function decides from `HelperSums::matches(installed)` and the operation. `Current(_)` passes every operation. `Previous(_)` passes the reads (`scope_check`, `check`, `retest` through `check_targets`, the recovery read `LivePending::pending` at gateway start, and the health type `ssh_reconnect`), so recovery still reads pending plans on a target that waits for its upgrade. `fix_plan` refuses `Previous` before any plan is kept, on the existing `Gate::Stopped` path of `gate_and_check`: a `refusal` line with reason `helper_too_old`, a response line with state `refused` and reason `helper_too_old`, and the `not_a_finding` response, so `seawall fix plan` exits 1 and `crates/cli` does not change. `Unknown` keeps the first slice's `helper_checksum_mismatch` refusal. The `scope_check` response marks a target on the previous helper with the reason `previous_helper` and the state `clean`, and its record line stays the first slice's `check` line. `helper/SHA256SUMS.previous` is empty until the first release (HS2), so `Previous` cannot occur on a real target before it. Unit tests of the function cover `Current`, `Previous` and `Unknown` with sums parsed from test strings, for a read, for the recovery read and for `fix_plan`, and a unit test asserts the `fix_plan` response shape on `Previous`. The `refusal` line of `fix_plan` on `Previous` has the outputs `{"reason":"helper_too_old","expected":<the matched previous line>,"installed":<hex>}`, the unit test asserts them, and `docs/agents.md` names them next to the `Unknown` case.
*   **`outputs.expected` of a version 1 gate line.** The design says: the line that matched, or else the current line of the target's architecture. The gate reads only `helper_checksum`, so on `Unknown` the gateway does not know the target's architecture. The line then holds the current `x86_64` line, the architecture of the range and of the test server. `docs/agents.md` says so. CL1's version 2 line carries the object form with `helper_arch` `none`.
*   **The executor.** `crates/executor/src/main.rs` accepts `SumMatch::Current(_)` only. `Previous` and `Unknown` refuse with `helper_checksum_mismatch`, and the detail names the installed checksum and both current lines. A unit test covers the three cases.
*   **The test servers.** `crates/gateway/tests/support/ssh_server.rs` `helper_checksum()` returns the hex of the `seawall-helper-x86_64` line of `helper/SHA256SUMS` (parsed with `HelperSums`), not the SHA-256 of a file. `crates/executor/tests/executor_tests.rs` does the same, and a test there checks that the `aarch64` line also passes the executor's gate and that a line of neither file is refused. `gateway_tests.rs` asserts `outputs.expected` equal to the `x86_64` line on a mismatch.
*   **`helper/tests/refused_input.sh` stays, reduced to `--list`.** The design deletes it, but `range/test-m2.sh` (the `refused-input` case, lines 519 to 520) reads `helper/tests/refused_input.sh --list`, and "Pass when" requires M2's range test to pass unchanged. So the file stays until CL2 task 10 deletes `range/test-m2.sh`. Its run mode, which starts the shell helper with `sh`, is deleted, with `--on-target`, the root refusal, the `accepted` cases and the helper path argument. `--list` prints the same lines as before. A check before the change saves the `--list` output at 80ff5fd, and the new output must be byte for byte the same. The task entry of check_library.md says "Modify: `--list` only, deleted with `range/test-m2.sh` in CL2 task 10", and CL2 task 10 lists the file as Delete. `crates/helper/tests/common/mod.rs` keeps its copy of the cases, and `binary.rs` and `refused_input.rs` run them on the Rust helper.
*   **`scripts/check.sh`.** Step 10 is `helper-build`: `cargo run --locked -p xtask -- helper-build --check`, when `Cargo.toml` exists, else `SKIP`. A6 holds on macOS ([check-library-answers.md](../../check-library-answers.md) "A6": macOS, aarch64 Linux and x86_64 Linux give the bytes of `helper/SHA256SUMS`), so the step runs the same on macOS and on Linux, and the `cargo check` branch of "macOS and A6" is not written. AGENTS.md "Before you begin" says that A6 holds and that the branch is not needed. Step 6 lists `*.sh` and `.githooks/*` only. Every other mention of `helper-tests` in `scripts/`, the docs and `.claude/` is found with `git grep` and renamed.
*   **`range/up.sh`.** When `SEAWALL_RANGE_HELPER` is unset or empty, it runs `cargo run --locked -p xtask -- helper-build --target x86_64-unknown-linux-musl` from the repository root and uses `target/helper/seawall-helper-x86_64`. Otherwise it uses the binary that the variable names, which must be an absolute path to a regular file. The helper checks run after the tool and file checks and before the check of `<dir>/run/`. Before it creates `<dir>/run/`, it compares the SHA-256 of the binary with the `seawall-helper-x86_64` line of `helper/SHA256SUMS` and dies with `up.sh: the helper <path> has SHA-256 <hex>, helper/SHA256SUMS says <hex>` when they differ. `cargo` joins the tool check only when it builds. The helper leaves the `write_files` of the user data. The seed is `mkfs.vfat -n CIDATA -C <seed> 16384`, and `mcopy` copies `user-data`, `meta-data` and the binary as `seawall-helper`. `want_sum` is the amd64 line.
*   **`range/provision.sh`.** Step 3 mounts the seed read-only (`mount -o ro` of `/dev/disk/by-label/CIDATA` on a folder under `/var/lib/seawall-range/`), installs `seawall-helper` from it with `install -o root -g root -m 0755` to `/usr/local/sbin/seawall-helper`, and unmounts. A failed mount or install fails the script, as the other steps do, so up.sh sees no `helper_checksum` answer and times out with the console log.
*   **`range/test-m1.sh`, O1.** The `helper-checksum` case copies the tree and replaces the hex of the `seawall-helper-x86_64` line in the copy's `helper/SHA256SUMS` with 64 zeros, then builds `gateway-helper` from it. A `grep` checks that the copy changed. The case still expects `helper_checksum_mismatch` on `debian-clean`. Nothing else in test-m1.sh changes, apart from the header comment of the case.
*   **The pending plans of a shell helper** (follow-up of TEST-2360). `helper/install.md` gets an upgrade note: before the binary replaces a shell helper, `inspect pending` must print `none`, so confirm or reverse each pending plan with the shell helper first. The range starts fresh machines, so no range case changes.
*   **Documents (DOC1).** `helper/README.md`: the binary per architecture, `SHA256SUMS` and `SHA256SUMS.previous` in "Files" (follow-up of TEST-2361), how to build and test. `helper/install.md`: step 3 installs the binary of the target's architecture (`uname -m`), checked against its line of `helper/SHA256SUMS`, step 6 compares with that line, and a new section "Rebuild and compare" as "The Rust helper" gives it. `scripts/README.md`: the step. `docs/threat-model.md`: the helper is a Rust binary with `#![forbid(unsafe_code)]` and no shell, its root dependencies `rustix` and `sha2` (and `protocol`), checked by `cargo deny` and rule 20, and the checksum line per architecture. `docs/designs/seawall.md`: "The helper" and "Closed lists" say that the helper is a Rust binary from CL0 and that the lists continue in check_library.md, and the `helper/` file list, the helper line of "Verification Plan", the Decisions rows "Language" ("POSIX shell for the helper") and "On each target" ("the helper script") the `crates/gateway/src/scope.rs` entry of the file list ("the SHA-256 of `helper/seawall-helper`") and the `scripts/tests/test_helper_os_release.sh` (Create) entry of the file list say what CL0 replaced, each with a pointer to CL0 in check_library.md. Also, because their text goes stale: `range/README.md` (`SEAWALL_RANGE_HELPER`, the build, the seed, the source of the `refused-input` list, the up.sh paragraph that waits for "the checksum of `helper/seawall-helper`", and the `helper-checksum` row of the case table, which says what O1 replaced), `crates/helper/README.md` (the links to the deleted shell helper, and the paragraph "Nothing installs or runs this binary yet" goes), `crates/README.md` and `llms.txt` (the helper crate is no longer "not yet installed"), `crates/executor/README.md` and `docs/agents.md` (the current line, `previous_helper`, `helper_too_old` with its `refused` reason row and the `fix plan` path, and `outputs.expected`).
*   **HS1.** The task changes no file of `crates/protocol`, `crates/helper`, `crates/xtask` or `rust-toolchain.toml`, and `Cargo.lock` only as the decision on `sha2` says. `helper-build --check` runs in `scripts/check.sh` from this task on. **AN1.** No assumption is settled here: A6 and A7 stay as task 7 recorded them, and the range runs go to task 11. **MS1.** `MILESTONE` stays 0.
*   **Out of scope.** `helper-test` in the `integration` job and `qemu-user` (task 9). `seawall-range-test` (task 10). The milestone evidence (task 11). The release workflow (task 12). The batch entry that gives `not_checked` with `helper_too_old` (CL2). The version 2 gate line (CL1). The Rust doc comments of `crates/helper/src` and of `crates/protocol/src/parse/mod.rs` that name `helper/seawall-helper`: a change there is a change of `crates/helper` or `crates/protocol` (HS1), and they describe the port's origin.

## Targets

- [x] [crates/gateway/src/scope.rs](../../../crates/gateway/src/scope.rs) (Modify): `expected_helper_checksums()` as the decision says, `HELPER` and `expected_helper_checksum()` deleted, the unit test on the embedded files.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (Modify): `gate` uses the gate function, `Previous` passes reads and `fix_plan` refuses it with `helper_too_old`, `retest` and the recovery read pass `Previous` as reads, `scope_check` marks `previous_helper`, `outputs.expected` as the decision says, with unit tests.
- [x] [crates/gateway/src/health.rs](../../../crates/gateway/src/health.rs) (Modify): `ssh_reconnect` passes on `Current` or `Previous` and fails `helper_checksum_mismatch` on `Unknown`, the detail naming the current lines.
- [x] [crates/gateway/src/read.rs](../../../crates/gateway/src/read.rs) (Modify): the doc comment of `gate_checksum` names `expected_helper_checksums`.
- [x] [crates/gateway/Cargo.toml](../../../crates/gateway/Cargo.toml), [crates/executor/Cargo.toml](../../../crates/executor/Cargo.toml) and [Cargo.lock](../../../Cargo.lock) (Modify): `sha2` removed from the gateway and from the executor's dev-dependencies, in one `Cargo.lock` change. Then `cargo run --locked -p xtask -- helper-build` writes `helper/SHA256SUMS` again (HS1).
- [x] [crates/gateway/tests/support/ssh_server.rs](../../../crates/gateway/tests/support/ssh_server.rs), [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (Modify): the test server answers with the `x86_64` line, and the mismatch tests assert `outputs.expected` equal to it.
- [x] [crates/executor/src/main.rs](../../../crates/executor/src/main.rs) (Modify): the gate accepts `Current` only, with its unit test.
- [x] [crates/executor/tests/executor_tests.rs](../../../crates/executor/tests/executor_tests.rs) (Modify): the current line, and the `aarch64` line passes.
- [x] `helper/seawall-helper` (Delete).
- [x] [helper/tests/refused_input.sh](../../../helper/tests/refused_input.sh) (Modify, not Delete): `--list` only, as the decision says, the output byte for byte the same as at 80ff5fd.
- [x] `scripts/tests/test_helper_os_release.sh` (Delete). `crates/protocol`'s `os_release` parser tests and `crates/helper`'s tests cover the fact.
- [x] [scripts/check.sh](../../../scripts/check.sh) (Modify): step 6 without `helper/seawall-helper`, step 10 `helper-build`.
- [x] [range/up.sh](../../../range/up.sh) (Modify): the build or `SEAWALL_RANGE_HELPER`, the SHA-256 refusal, the 16 MiB seed with the binary.
- [x] [range/provision.sh](../../../range/provision.sh) (Modify): installs the binary from the seed.
- [x] [range/test-m1.sh](../../../range/test-m1.sh) (Modify): O1's change.
- [x] [helper/README.md](../../../helper/README.md), [helper/install.md](../../../helper/install.md) (Modify): as "Documents" says.
- [x] [AGENTS.md](../../../AGENTS.md) (Modify): "Before you begin" says that rustup installs the two musl targets of `rust-toolchain.toml` and that A6 holds, so `helper-build` runs the same on macOS and Linux. Step 6 drops `helper/seawall-helper`. Step 10 is `helper-build`, and the line on running as a normal user goes.
- [x] [scripts/README.md](../../../scripts/README.md) (Modify): the step.
- [x] [docs/threat-model.md](../../threat-model.md) (Modify): the Rust helper and its dependencies, the checksum line per architecture.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (Modify): "The helper", "Closed lists", the `helper/` file list, the helper line of "Verification Plan", the Decisions rows "Language" and "On each target", and the `crates/gateway/src/scope.rs` entry of the file list.
- [x] [docs/designs/check_library.md](../../designs/check_library.md) (Modify): task 8 lists `helper/tests/refused_input.sh` as Modify (`--list` only) and the documents this task adds, CL2 task 10 lists it as Delete.
- [x] [range/README.md](../../../range/README.md), [crates/helper/README.md](../../../crates/helper/README.md), [crates/README.md](../../../crates/README.md), [llms.txt](../../../llms.txt), [crates/executor/README.md](../../../crates/executor/README.md), [docs/agents.md](../../agents.md) (Modify): as "Documents" says.
- [x] `docs/tasks/test-2319`, `test-2327`, `test-2335`, `test-2336`, `test-2338` and `test-2342` `egm_lite_checklist.md` (Modify, found in exec): `scripts/check_docs.py` fails on their links to the deleted `helper/seawall-helper`. Each link becomes the plain path in backticks, and nothing else in those records changes.
- [x] `docs/tasks/test-2361/followups.md` and `docs/tasks/test-2360/followups.md`: no change. Their two task 8 items are done here, and the coordinator's follow-up task drops them.
- [x] Writing audit (rule 18) of every changed user-facing document: `helper/README.md`, `helper/install.md`, `scripts/README.md`, `docs/threat-model.md`, `range/README.md`, `crates/helper/README.md`, `crates/README.md`, `crates/executor/README.md`, `docs/agents.md`. better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one runs, recorded under "## Writing audit", one record per document and skill.
- [x] Targeted checks while iterating: `cargo fmt --all --check`, `cargo clippy -p gateway -p executor --all-targets --locked -- -D warnings`, `cargo test -p gateway -p executor --locked`, `shellcheck` on the changed shell files, `scripts/check_docs.py`. Then the runs of "Deferred empirical tests", and `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   `bash helper/tests/refused_input.sh --list` at 80ff5fd and after the change: `cmp` gives no difference.
*   `scripts/check.sh` on macOS: step `helper-build` passes, and no step names `helper/seawall-helper`.
*   `range/up.sh` with `SEAWALL_RANGE_HELPER` naming a binary with one changed byte: it dies with the SHA-256 line before it creates `<dir>/run/`. With the variable naming a relative path: it dies. Both runs happen on <range host>, because up.sh checks `/dev/kvm` and the tools before the helper.
*   The range: `range/up.sh`, `range/test-m1.sh` and `range/test-m2.sh` on <range host>, with <range user> and <range dir> from the range settings file, when the host can run the range. Then the `integration` run of the pull request, which runs the same three on `ubuntu-26.04` with the amd64 binary that `range/up.sh` builds.

## Unverified blind-spot risks

*   [⚠️ UNVERIFIED] The seed device of both range images is `/dev/disk/by-label/CIDATA` once the machine runs `runcmd`, and its `vfat` mounts read-only there. Verified by the range run of "Deferred empirical tests".
*   [⚠️ UNVERIFIED] The `integration` job builds the helper inside `range/up.sh` with the toolchain and the musl target that `rustup toolchain install` put there, and the job stays within its time limit. Verified by the `integration` run of the pull request.
*   [⚠️ UNVERIFIED] The `ci` job builds both musl targets in `scripts/check.sh`, with `RUSTC_WRAPPER: sccache` and the GHA backend. Task 7's runs 50443383115 and 50446440022 ran `helper-build --check` on `ubuntu-26.04` with exit 0, but in a temporary workflow without sccache. Its time adds to the job. Verified by the `ci` run of the pull request.

## Pre-review exclusions

*   The TEST-2361 follow-ups other than the "Files" list of `helper/README.md`: the `xtask` README wording, the A6 crate list, the `CARGO_CACHE_RUSTC_INFO` P2 (a change of `crates/xtask`, HS1) and the workflow comments (task 9).
*   The comment of `range/test-m2.sh` that says `scripts/check.sh` runs the unsendable cases: the file stays unchanged ("Pass when"), and CL2 task 10 deletes it.
*   `docs/m0-answers.md` and the records of earlier tasks, which name the shell helper as it was.

## Writing audit

Each skill ran over the changed text of each document, in the order better-writing, no-ai-slop (detect, then edit), humanizer, with each skill's fixes applied before the next.

| Document | better-writing | no-ai-slop | humanizer |
| --- | --- | --- | --- |
| `helper/README.md` | The 27-word opening sentence split in two. | Colons are file-list labels, no pattern found. No change. | No pattern found. No change. |
| `helper/install.md` | Four sentences over 20 words split: the `FAILED` stop, the pending-plan step, the rebuild opening, the intro list. Conditions moved before the command ("If it prints ..."). Code-review fixes: the new pointer to "Replace a shell helper" and the `&&` sentences are within 20 words, no finding. | No pattern found. No change. Code-review fixes: no pattern found. | No pattern found. No change. Code-review fixes: no pattern found. |
| `scripts/README.md` | No finding. | No pattern found. No change. | No pattern found. No change. |
| `docs/threat-model.md` | Two long sentences of "The helper checksum" split, the file name moved to the subject. | Colon reveal "It starts no shell: it runs ..." made two sentences. | No pattern found. No change. |
| `range/README.md` | The seed paragraph and the last provision step split into shorter sentences. Code-review fixes: the seed sentence lost its size claim, no finding. | No pattern found. No change. Code-review fixes: no pattern found. | No pattern found. No change. Code-review fixes: no pattern found. |
| `crates/helper/README.md` | The 31-word sentence on the same words and codes split. The first paragraph, then six sentences, split in two. | Colon reveal in the opening sentence rewritten as a plain sentence. | No pattern found. No change. |
| `crates/README.md` | No finding: a table cell. | No pattern found. No change. | No pattern found. No change. |
| `crates/executor/README.md` | The colon sentence on the previous helper split in two. | No pattern found. No change. | No pattern found. No change. |
| `docs/agents.md` | The `scope_check` opening and the `helper_too_old` sentence split or shortened. Code-review fixes: the `fix_plan` gate-stop sentence became three sentences of at most 22 words, no finding. | No pattern found. No change. Code-review fixes: no pattern found. | No pattern found. No change. Code-review fixes: no pattern found. |

Spec review: required

## Code-review fixes

The triage of `code-review.md` marks [3] to [7] to fix. Each is fixed:

*   [3] `crates/gateway/src/main.rs`: the line "The response of a `fix_plan` that found no finding for the argument." moved above `fn not_a_finding`.
*   [4] `docs/agents.md`, the `fix_plan` section: the gate-stop response shows `"lines":[...]` and says that `lines` holds one gate line with state `refused` and the reason.
*   [5] `range/up.sh` and `range/README.md`: the claim "a static binary of a few MiB" is dropped in both places.
*   [6] `helper/install.md` step 3: `sha256sum -c` and `install` are joined with `&&`, so a failed check installs nothing.
*   [7] `helper/install.md` step 3: a pointer to "Replace a shell helper" now comes before the install block.

The three P3 findings of `followups.md` are the same as [3], [4] and [5], so they are fixed too.

## Handoff

*   Step done: code-review fixes [3] to [7], see "## Code-review fixes".
*   Reviewed head: 5481ccdd5d764cbbb8b5e5407a97d05f9356089e.
*   Head: the commit "fix: code-review findings of TEST-2362".
*   Next: diff review of the fixes (rule 16), input `git diff 5481ccdd5d764cbbb8b5e5407a97d05f9356089e`.
*   Read: this checklist, `code-review.md`.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
