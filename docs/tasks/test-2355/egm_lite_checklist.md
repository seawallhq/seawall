# Checklist: answers document and start check (CL0 task 1)

Macro task: 01a28b86-cd5c-7418-9cc7-30b8e84b4530
Task id: test-2355
Branch: task/test-2355
Review baseline: 572dee0b02255b64f5799dab60a32ae0f26428dc
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, AN1, DOC1), "Order and dependencies", "Shared interfaces and where they are first defined" (the row of `docs/check-library-answers.md`), "CL0 Rust helper" ("Pass when", "Start check", "Interfaces": "macOS and A6" and "The aarch64 test", "Tasks." task 1), "Assumptions" (A6, A7, A14), "The Rust helper" ("Reproducible builds")
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" and "The integration check" (a Markdown-only change is light), rule 3 (Records), rule 9 (Pushing), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2 and TEST-2352 are on `main`), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: the temporary workflow pins its actions and rustup as `integration.yml` does)

## Goal

Create `docs/check-library-answers.md`, the answers document of the check library (AN1). It records the start check of CL0 and the answers of A6 and A7 from a trial build on macOS and on the GitHub-hosted runner. A14 is answered by the start check. Later tasks add their answers to it.

## Dependency

M2 has closed: its last task, M2-G (TEST-2350), is on `main` at 572dee0, the review baseline. The design task TEST-2352 is on `main` at 6fed0b3, with AGENTS.md line 3 and `llms.txt`. The branch starts at 572dee0. No code of an unmerged task is needed.

## Decisions

*   **Start check.** For each M2 deliverable that "Start check" names, the document gives its path and the commit on `main` that added it (`git log --diff-filter=A` for files, the merge commit of the command for `stop`, `resume` and `seawall uninstall`). Found at planning time: `crates/gateway/src/recover.rs` in 5653113 (TEST-2347), gateway `stop` and `resume` in 5653113 with the command line's `stop` and `resume` in 52712fa (TEST-2348), `packaging/seawall-retest.service` and `.timer` and `seawall uninstall` in 86cfa6c (TEST-2349), `range/test-m2.sh` in 572dee0 (TEST-2350), after `range/test-m1.sh` in e1616e6 (TEST-2341). The builder writes the full shas and checks each once more at exec time.
*   **A14 holds.** M2's range test is `range/test-m2.sh`, so no document needs the name corrected, and the three designs stay unchanged.
*   **Trial build, not the helper.** `crates/helper` and `xtask` do not exist yet (tasks 5 and 7). The trial builds a throwaway crate outside the repository: a `main` that prints one line, and one integration test that runs the built binary as a child process (the case of `tests/binary.rs`). It uses the pinned toolchain 1.100.1, the two targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, the profile settings of "Reproducible builds" (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`) and `RUSTFLAGS=-C target-feature=+crt-static -C linker=rust-lld`.
*   **A6 on macOS.** On the build machine (macOS, arm64), `rustup target add` the two targets for 1.100.1, then `cargo build --release --target <triple>` for each. A6 holds on macOS when both link and `file` shows a statically linked ELF of the right architecture. The document records the commands, the exit codes and the `file` output. When the link fails, it records the error and that the `helper-build` step on macOS takes the `cargo check` branch of "macOS and A6".
*   **A6 and A7 on the runner.** A temporary workflow `.github/workflows/trial-a6-a7.yml`, on `push` to `task/test-2355` only, with `permissions: contents: read`, on `ubuntu-26.04`. It installs rustup at the version and checksum that `integration.yml` pins and `actions/checkout` at its pinned sha, then `qemu-user` and `qemu-user-binfmt` from the runner's packages. It writes the trial crate in `$RUNNER_TEMP`, builds both targets as on macOS (A6 on Linux), and runs `cargo test --target aarch64-unknown-linux-musl` with `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64`, where the test starts the aarch64 binary through binfmt (A7). It prints `file`, `sha256sum` and the `dpkg-query -W` versions of the QEMU packages. The builder pushes the branch, waits for the run with `gh run watch <run id> --exit-status`, records the run URL, its date and the lines behind each answer, then deletes the workflow in a later commit, before the diff review. The workflow is not a gate file and never reaches `main`.
*   **Document form.** Like [docs/m0-answers.md](../../m0-answers.md): an opening paragraph that names the design and the runs behind the answers, then one section each: "Start check" (a table: deliverable, path, commit, task), "A14", "A6" and "A7". Each answer says "holds" or "does not hold" and gives the commands and the output behind it. A closing note says that each later milestone adds its answers here (AN1). No local absolute path, no host detail of the range: the range is not used in this task.
*   **HS1 and DOC1.** No file of `crates/protocol`, `crates/helper`, `Cargo.lock` or `rust-toolchain.toml` changes, so `helper/SHA256SUMS` is out of scope (it does not exist until task 7). The task changes no behavior, so DOC1 names no other document. AGENTS.md "Before you begin" gets the A6 branch in task 8, which adds the musl targets, not here. `llms.txt` stays as it is: it does not list `docs/m0-answers.md` either.

## Change targets

- [x] `docs/check-library-answers.md` (create): the start check with full shas, A14, and A6 and A7 with the commands and output of the macOS trial and the runner trial.
- [x] `.github/workflows/trial-a6-a7.yml` (create, then delete before the diff review): the runner trial of A6 and A7, as the decisions say. Its run URL goes in the document.
- [x] Trial build on macOS in the scratchpad, outside the repository, as the decisions say. Commands and output go in the document.
- [x] Writing audit (rule 18) of `docs/check-library-answers.md`: better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full, each skill's fixes in before the next runs. Findings, or "no finding", per skill under "## Writing audit".
- [x] Checks: `scripts/check_docs.py`, `git diff --stat 572dee0 -- .github/` empty at the end, and `scripts/check.sh` before the diff review.

## Test plan

*   `scripts/check_docs.py` passes: links, wording, no local absolute path.
*   Each start-check sha resolves with `git cat-file -e <sha>^{commit}`, is an ancestor of `main` (`git merge-base --is-ancestor`), and `git show --stat` of it lists the path the table gives.
*   The A6 and A7 answers quote the output of runs whose URL or command is in the document. A failed trial is an answer too ("does not hold"), not a failed task, as long as the output is recorded.
*   At the end, `git diff --stat 572dee0` lists only `docs/check-library-answers.md` and the records folder, so `scripts/check-integration.sh` reads the change as light.

## Pre-review exclusions

*   A6's byte comparison in two folders, A7 against the real helper and the range runs belong to task 11 ("The milestone's evidence"). This task answers A6 and A7 from the trial only.
*   The `helper-build` step, its macOS branch in `scripts/check.sh` and the AGENTS.md line on it are task 8.
*   No crate, no `Cargo.toml` and no `rust-toolchain.toml` change.

## Writing audit

`docs/check-library-answers.md`:

*   better-writing (concept class): four findings, all fixed. A 28-word sentence on the trial test split in two. "now" in the start-check table became "moved to". The passive "the targets were added with" became active. A 24-word sentence in A7 split in two.
*   no-ai-slop, detect mode: one finding, interpretive metadiscourse with a colon reveal, "That is expected: the trial does not set ...". Edit: the lead-in removed, the sentence states the cause. No other pattern.
*   humanizer: no finding. The page is plain reference prose, and no passage needed a change.
*   Code-review fix, A7 sentence on the last command (now two sentences): better-writing, no finding (10 and 13 words, concept class). no-ai-slop, detect mode: no finding. "directly, not through cargo" is a real contrast that carries the cause. humanizer: no finding, the contrast is kept under section 1.

Spec review: not required

## Code-review fixes

*   Finding 1 (nit), A7 in `docs/check-library-answers.md`: fixed. The sentence now says that the last command ran the binary directly, not through cargo, and that only cargo reads the runner variable, so binfmt started it through `qemu-aarch64`.
*   Finding 2 (nit), the cause of the different SHA-256 sums in A6: not fixed here, it is in followups.md for CL0 task 11.

## Handoff

*   Step done: code-review fixes. Finding 1 fixed in docs/check-library-answers.md (A7). Finding 2 is in followups.md.
*   Head: the commit "docs: code-review fixes (TEST-2355)" on task/test-2355.
*   Last reviewed head: 7b8ca8b3b372fa8cca1de637618e5eaf199624fe. Fix diff: diff-round-2.diff in the runner scratchpad.
*   Next: diff review round 2 of the fixes.
*   Read: "## Code-review fixes" in this checklist, code-review.md and docs/check-library-answers.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
