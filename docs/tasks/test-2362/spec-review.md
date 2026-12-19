# Spec review: test-2362

## Round 1

[P1] Targets, "Documents (DOC1)": three statements that this task makes false are not in the plan. `crates/README.md` line 12 says that the helper crate is "The Rust port of the helper, read and write sides, not yet installed". `llms.txt` line 39 says the same ("seawall-helper, not yet installed"). `crates/helper/README.md` line 7 says "Nothing installs or runs this binary yet. Targets still run the shell helper, until CL0 task 8 switches them". The checklist plans to change `crates/helper/README.md` only for "the links to the deleted shell helper". After the merge, the range installs this binary and the tool gates on its checksum, so all three are wrong (AGENTS.md rule 18). Fix: add `crates/README.md` and `llms.txt` as Modify targets, and say that `crates/helper/README.md` also loses the "Nothing installs or runs this binary yet" paragraph. Add `crates/README.md` to the writing audit list, because it is a user-facing document.

[P2] Targets, `docs/designs/seawall.md`: the plan covers "The helper", "Closed lists", the `helper/` file list and the Verification Plan line. Other lines also go stale. The Decisions table, lines 126 and 127, says "POSIX shell for the helper" and "the helper script". The `crates/gateway/src/scope.rs` entry of the file list, line 542, says that the expected checksum is "the SHA-256 of `helper/seawall-helper` built into the gateway". Fix: add these three lines to the seawall.md item, each with a pointer to CL0 in check_library.md, the same way the other items do.

[P2] Decisions, "The gate in the gateway": the pure function takes the operation, and the plan names scope_check, check, ssh_reconnect and fix_plan. `gate()` in `crates/gateway/src/main.rs` has two more callers. `retest` reaches it through `check_targets`. The recovery read `LivePending::pending` (`inspect pending` at gateway start) calls it directly. Their operation is not stated. Fix: say that `retest` and the recovery read count as reads and pass on `Previous`, so recovery still reads pending plans on a target that waits for its upgrade. Add a unit test case for the recovery operation.

[P2] Decisions, "The gate in the gateway": the plan does not give the shape of the `fix_plan` response on `Previous`. Today `gate_and_check` turns a stopped gate into `{"ok":false,"error":"not_a_finding","lines":[...]}`, and `seawall fix plan` maps that error to exit 1 (docs/agents.md, the fix plan table). A new top-level error `helper_too_old` would need a change in `crates/cli`, which is not a target. Fix: state that `Previous` on `fix_plan` takes the existing `Gate::Stopped` path: a `refusal` line with reason `helper_too_old`, a response line with state `refused` and reason `helper_too_old`, and the `not_a_finding` response. Then docs/agents.md adds the row to the `refused` reason table, and a unit test asserts this shape.

[P3] Targets, `crates/executor/tests/executor_tests.rs`: the only use of `sha2` there is the SHA-256 of the shell helper (lines 22 and 241). Once the test reads the line from `HelperSums`, the executor's `sha2` dev-dependency has no use. Fix: remove it from `crates/executor/Cargo.toml` together with the gateway's `sha2`, in the same Cargo.lock change, and write `helper/SHA256SUMS` again under HS1 as the `sha2` decision already says.

### Triage

*   [1] [P1] PROPOSE FIX (applied): confirmed. [crates/README.md](../../../crates/README.md) line 12 and [llms.txt](../../../llms.txt) line 39 say "not yet installed", and [crates/helper/README.md](../../../crates/helper/README.md) line 7 says "Nothing installs or runs this binary yet". The checklist adds `crates/README.md` and `llms.txt` as Modify targets, the decision "Documents (DOC1)" says that `crates/helper/README.md` loses that paragraph, and the writing audit item names `crates/README.md`.
*   [2] [P2] PROPOSE FIX (trivial, applied): confirmed. The Decisions table of [seawall.md](../../designs/seawall.md) says "POSIX shell for the helper" and "the helper script", and the `crates/gateway/src/scope.rs` entry of the file list says "the SHA-256 of `helper/seawall-helper` built into the gateway". The seawall.md item and target add the two table rows and the `scope.rs` entry, each with a pointer to CL0 in check_library.md.
*   [3] [P2] PROPOSE FIX (trivial, applied): confirmed. `gate()` in `crates/gateway/src/main.rs` has five callers, among them `retest` through `check_targets` and `LivePending::pending` (the recovery read). The decision "The gate in the gateway" now says that `retest` and the recovery read are reads and pass on `Previous`, and the unit tests add the recovery operation.
*   [4] [P2] PROPOSE FIX (trivial, applied): confirmed. `gate_and_check` turns a stopped gate into `not_a_finding`, and docs/agents.md maps that error to exit 1. The decision now says that `Previous` on `fix_plan` takes the `Gate::Stopped` path: a `refusal` line with reason `helper_too_old`, a response line with state `refused` and reason `helper_too_old`, and the `not_a_finding` response, so `crates/cli` does not change. docs/agents.md adds the `refused` `helper_too_old` row, and a unit test asserts the shape.
*   [5] [P3] PROPOSE FIX (trivial, applied): confirmed. `sha2` in `crates/executor/tests/executor_tests.rs` serves only the SHA-256 of the shell helper (lines 22 and 241). The gateway's `sha2` serves only `HELPER` in `scope.rs` and the test server's checksum, so both go. The Cargo.toml target now removes `sha2` from the gateway and the executor's dev-dependencies in one `Cargo.lock` change, and `helper/SHA256SUMS` is written again under HS1.

Final verdict: findings 1 P1, 3 P2, 1 P3

## Round 2

[✅ LGTM]

[P2] Decision "The gate in the gateway": the checklist gives the response of `fix_plan` on `Previous` (`refused`, `helper_too_old`, `not_a_finding`), but not the `outputs` of its `refusal` record line. "CL0 Rust helper", "Interfaces." says that version 1 gate lines keep `outputs.expected` as "the line that matched", and on `Previous` that is the previous line. Fix: state the outputs, for example `{"reason":"helper_too_old","expected":<the matched previous line>,"installed":<hex>}`. Have the `fix_plan` unit test on `Previous` assert them, and have `docs/agents.md` name them next to the `Unknown` case.

[P2] Decision "Documents (DOC1)", `range/README.md`: the list leaves out two passages that this task makes stale. Line 67 says that up.sh waits for "the checksum of `helper/seawall-helper`". The `helper-checksum` row of the case table (line 139) says "A gateway whose built-in helper has one more comment line", which O1 replaces with a zeroed `x86_64` line in `helper/SHA256SUMS`. Fix: name both passages in the `range/README.md` item.

[P2] "Deferred empirical tests", the `SEAWALL_RANGE_HELPER` refusal runs: the checklist does not say where the SHA-256 check sits in up.sh, or on which host the runs happen. up.sh checks `/dev/kvm`, `qemu-kvm` and the tool list first. If the new check comes after them, the two runs die at `/dev/kvm` on macOS and prove nothing. Fix: say that the helper check runs after the tool and file checks, and that both runs happen on the range host (or on another Linux host with KVM). Or put the absolute-path and SHA-256 checks before the KVM check, and say so.

[P2] "Unverified blind-spot risks", third item: runs 50443383115 and 50446440022 came from task 7's temporary workflow. They did not run in the `ci` job, which sets `RUSTC_WRAPPER: sccache` with the GHA backend. So `helper-build --check` with sccache inside xtask's wrapper has no run on record yet. Fix: tag the item [⚠️ UNVERIFIED], verified by the pull request's `ci` run, or cite a run that used sccache.

[P3] Decision "Documents (DOC1)", `docs/designs/seawall.md`: the `scripts/tests/test_helper_os_release.sh` (Create) entry of the file list (line 508) names a file that this task deletes. Fix: add it to the list of entries that get a pointer to CL0.

[P3] Decision "Out of scope": `crates/protocol/src/parse/mod.rs` line 3 also names `helper/seawall-helper` in a doc comment. A change there touches `crates/protocol` (HS1), the same reason the checklist gives for `crates/helper/src`. Fix: add it to that exclusion so the diff review does not raise it.

### Triage

1. [P2] `fix_plan` outputs on `Previous`: PROPOSE FIX. The decision "The gate in the gateway" now gives the `refusal` outputs `{"reason":"helper_too_old","expected":<the matched previous line>,"installed":<hex>}`, the unit test asserts them, and `docs/agents.md` names them next to the `Unknown` case.
2. [P2] `range/README.md` stale passages: PROPOSE FIX. Confirmed: the up.sh paragraph names "the checksum of `helper/seawall-helper`", and the `helper-checksum` row names "one more comment line". The `range/README.md` item of "Documents (DOC1)" now names both.
3. [P2] Place of the helper check in up.sh: PROPOSE FIX. Confirmed: up.sh checks `/dev/kvm` (line 68), `qemu-kvm` and the tools before anything else. The `range/up.sh` decision now puts the helper checks after the tool and file checks and before the `<dir>/run/` check, and "Deferred empirical tests" runs both refusal runs on <range host>.
4. [P2] sccache in the `ci` job: PROPOSE FIX. Confirmed: `.github/workflows/ci.yml` uses sccache with the GHA backend. The item is tagged [⚠️ UNVERIFIED], verified by the `ci` run of the pull request.
5. [P3] `scripts/tests/test_helper_os_release.sh` entry of seawall.md: PROPOSE FIX. Confirmed at line 508. Added to the entries that get a pointer to CL0.
6. [P3] `crates/protocol/src/parse/mod.rs` doc comment: PROPOSE FIX. Confirmed at line 3. Added to the "Out of scope" exclusion with HS1 as the reason.

All six fixes are checklist text, trivial and clearly right, so none goes to `followups.md`.

Final verdict: LGTM
