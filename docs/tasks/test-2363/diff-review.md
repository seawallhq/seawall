# Diff review: test-2363

## Round 1

Reviewed head: 676781b6b017bd5b27fe544f086cf3748dc21947

[P1] docs/tasks/test-2363/egm_lite_checklist.md lines 8-17: the writing audit records were spliced into the middle of the "AGENTS.md rules for the reviewers:" line instead of being added as their own section. The edit anchored on the text `## Gate changes` inside the backticks of that line (the rule 8 entry), not on the real "## Gate changes" heading at line 63. Now line 8 ends at "rule 8 (Merging: the gate files and `## Writing audit", the six audit records follow as loose bullets, and line 17 starts with "## Gate changes`, whose acceptance line only the owner writes), rule 10 ...". So the checklist has no "## Writing audit" heading, though the Target at line 45 says the records are "recorded under "## Writing audit"". Line 17 renders as a stray level-2 heading. The reviewers' rule list is cut in two, so rules 10, 11, 12, 13, 17, 18 and 20 now sit under that stray heading, not on the "AGENTS.md rules for the reviewers:" line. scripts/merge.sh does not take the stray heading for a second "Gate changes" section, because its title is longer, but the rule 18 audit record is not where the checklist and the review prompt look for it. Fix: put line 8 back as it was at 62a7cd7, one line that ends with "... "Lessons from earlier repositories" (the test clears `GIT_*` and starts no virtual machine)". Then add the six records under a "## Writing audit" heading of their own, for example after "## Targets" or before "## Gate changes", with no other change to their text.

Notes (no finding): I checked the rest of the diff. scripts/check-integration.sh runs `cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl` from the repository root (the script does `cd "$root"`). It runs after the two setup checks and before the `finish` trap and the `rm -rf`, and it fails as `aarch64` without a call of range/down.sh. xtask sets `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64` and links with rust-lld, so the job needs no cross C toolchain. rust-toolchain.toml already lists the aarch64 musl target. `bash scripts/tests/test_check_integration.sh` passes every case locally, the new `FAIL aarch64` case included, and shellcheck is clean on both shell files. The documentation changes agree with the code: AGENTS.md "The integration check", scripts/README.md, crates/xtask/README.md (its callers, checked against range/up.sh, scripts/check.sh and helper/install.md) and the failure line in docs/designs/check_library.md. The "## Gate changes" section names both gate files and has no "Accepted by:" line. The two [⚠️ UNVERIFIED] risks (the helper tests under qemu as the runner's user, and the job's time) are correctly deferred to the pull request's `integration` run. The diff adds no pinned dependency.

### Triage

*   [1] [P1] PROPOSE FIX (applied): confirmed. The build step's edit anchored on the `## Gate changes` text inside the rule 8 entry of the "AGENTS.md rules for the reviewers:" line. That line is back as it was at 62a7cd7, and the six records now sit unchanged under their own "## Writing audit" heading, before "## Gate changes".

Final verdict: findings 1

## Round 2

Reviewed head: 885da2c525b13e1c3da0bb3af0a959a42bfe5b40

[✅ LGTM]

[P3] AGENTS.md line 77 ("The integration check"): "scripts/tests/test_check_integration.sh checks both steps with stub range scripts in step 9 of scripts/check.sh" leaves out the stub `cargo` that the test now puts first on PATH for the `helper-test` call. Fix: "with stub range scripts and a stub `cargo`".

[P3] scripts/tests/test_check_integration.sh lines 4-11: the reflowed header comment has two lines far longer than the rest ("files, docs/ or .claude/ only is light; ... a rename of a heavy file to a light path, an all-zero base, an unknown" and "base and a missing base are heavy. Step 2: every heavy case first calls cargo run ... helper-test"). Fix: rewrap the paragraph to the ~100-column width of the other lines.

Notes (no finding): the round 1 P1 is fixed: the "AGENTS.md rules for the reviewers:" line is whole again, and the six records sit under their own "## Writing audit" heading, one per document and skill. scripts/check-integration.sh runs the `helper-test` call from the repository root after both setup checks and before the `finish` trap, the `rm -rf` of `<dir>/logs` and `<dir>/m2-record` and range/up.sh, and fails as `aarch64` with exit 1 and no range/down.sh. A light change and an existing `<dir>/run/` never reach it. xtask `helper-test` sets `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64` (crates/xtask/src/main.rs lines 497-503 and 755-761). The workflow installs `qemu-user` and `qemu-user-binfmt`, lists them in `dpkg-query`, and checks that `/proc/sys/fs/binfmt_misc/qemu-aarch64` is readable and its first line is `enabled`, with an `::error::` line otherwise. It prints the entry. The last-line check of the run step is unchanged and still matches `PASS range`. `bash scripts/tests/test_check_integration.sh` passes all 20 cases locally, the new `FAIL aarch64` case and both `GIT_DIR` cases included. The test checks that `m2-record` and `logs` survive a failed `helper-test`. shellcheck is clean on both shell files. AGENTS.md, scripts/README.md, crates/xtask/README.md and the failure line in docs/designs/check_library.md agree with the code. The task leaves crates/, Cargo.lock and rust-toolchain.toml alone, so HS1 needs no SHA256SUMS change. "## Gate changes" names both gate files and has no "Accepted by:" line. The commits carry no AI attribution. The two [⚠️ UNVERIFIED] risks (the helper tests under qemu as the runner's user, and the job's time) are deferred to the pull request's `integration` run, as the checklist says. The change adds no pinned dependency: `qemu-user` and `qemu-user-binfmt` are distribution packages, like the job's other packages.

### Triage

*   [1] [P3] PROPOSE FIX (deferred to followups.md): confirmed. AGENTS.md line 77 says the test uses "stub range scripts" only, while the test header (lines 3-4) also puts a stub `cargo` first on PATH for the `helper-test` call. The round passed, so the fix waits for a later edit of AGENTS.md (rule 5).
*   [2] [P3] PROPOSE FIX (deferred to followups.md): confirmed. Lines 5 and 6 of the header comment in scripts/tests/test_check_integration.sh run to 148 and 116 columns, the others to about 95, and line 10 breaks after 45. The round passed, so the rewrap waits for a later edit of that file (rule 5).

Final verdict: LGTM
