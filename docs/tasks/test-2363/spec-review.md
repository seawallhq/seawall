# Spec review: test-2363

## Round 1

[✅ LGTM]

[P2] Targets, .github/workflows/integration.yml: the TEST-2361 follow-up for task 9 (docs/tasks/test-2361/followups.md, P3 from spec review round 1) asks that the comment "Installs the channel and components of rust-toolchain.toml." above `rustup toolchain install` say "channel, components and targets" in both ci.yml and integration.yml "when task 9 edits the workflows". This task edits integration.yml and now depends on the aarch64 target that this step installs ("The workflow" decision says so). The pre-review exclusion "The TEST-2361 follow-ups on the workflow comments other than those this task touches" does not say whether this comment is touched. Fix: list the comment fix in the integration.yml target ("the comments"), and either fix ci.yml's copy too or state in the exclusion that ci.yml's copy stays a follow-up, so the follow-up is closed or carried on explicitly.

[P3] Decisions, "The workflow": the binfmt check only tests that `/proc/sys/fs/binfmt_misc/qemu-aarch64` exists. A stale or disabled entry from the runner image, or one whose interpreter is not the installed `qemu-aarch64`, would pass the check and fail later inside `binary.rs` with a less clear message. Fix: also check that the entry's first line is `enabled` and print the entry (`cat`) in the log, next to the `dpkg-query` lines.

[P3] Decisions, "The test": the new `FAIL aarch64` case checks the exit, the last line and no range stub call, but not the claim that a failed test "touches nothing in `<dir>`". Fix: in that case, create `$tmp/range-dir/m2-record` (and `logs`) before the run and check that they still exist afterwards. Optionally let the stub `cargo` record `$PWD` too, so the test checks that the call runs from the repository root.

### Triage

*   [1] [P2] PROPOSE FIX (trivial, applied): confirmed. [followups.md](../test-2361/followups.md) of TEST-2361 asks for "channel, components and targets" in the toolchain comment of both workflows when task 9 edits them. The decision "The workflow" and the `integration.yml` target now name that comment. This task does not change `.github/workflows/ci.yml`, so the pre-review exclusion says that its copy stays a follow-up, carried in [followups.md](followups.md).
*   [2] [P3] PROPOSE FIX (trivial, applied): the binfmt check of the decision "The workflow" now also requires `enabled` on the entry's first line and prints the entry with `cat` in the log. The target and the gate change say so.
*   [3] [P3] PROPOSE FIX (trivial, applied): the decision "The test" now creates `$tmp/range-dir/m2-record` and `$tmp/range-dir/logs` before the `FAIL aarch64` run and checks that they still exist, and the stub `cargo` records `$PWD` so that the heavy cases check the call runs from the repository root.

Final verdict: LGTM
