# Diff review: TEST-2336

## Round 1

Reviewed head: 733927feeaf914ec50f482400ab7429a378ccb3a

[✅ LGTM]

Reviewed head 733927feeaf914ec50f482400ab7429a378ccb3a against the merge base 1139f107eac7e8682faf0d1882731d46e3a92da4 (README.md and the task checklist).

Checked:
- README.md "State of the project" (lines 35-46): every command it names exists in crates/cli/src/main.rs (`Init`, `ScopeCommand::Check`, `EvidenceCommand::{Verify, Export, Anchor}`), and the wording follows the doc comments and the design section "7. `crates/cli/` (M0 to M2)": `init` creates the installation identifier and the two SSH key pairs, `scope check` checks the pinned host key and the helper checksum (crates/gateway/src/scope.rs, crates/gateway/src/read.rs), `evidence export` copies the record and checks the copy, and `evidence anchor` writes the last fingerprint to a file kept off the machine.
- helper/seawall-helper has the modes `inspect`, `apply`, `confirm` and `reverse`.
- Checks go to M1 and fixes to M2, as in the design's "Milestones". The command line has none of the M1 or M2 commands yet.
- The milestone line, the line on later slices and the install links stay. No other section changes. No other Markdown file says the tool does nothing.
- Writing audit (rule 18): docs/tasks/test-2336/egm_lite_checklist.md "## Writing audit" has an entry for README.md for better-writing, no-ai-slop and humanizer, each with findings or "no finding". The edits it records change only wording.
- Rules 3, 10, 11 and 12: the records hold `Spec review: not required` (one documentation file, no code), the commits use Conventional Commits and the required identity, there is no AI attribution, and the task is small. `scripts/check_docs.py` passes at the head (132 files, 0 problems).
- No dependency changes, so rule 20 does not apply. No [⚠️ UNVERIFIED] or [⏳ ACK] tag is left.

[P3] README.md line 40: `seawall scope check` also takes one target name (`scope check [<name>]`). "check each target" covers the default only. Optional fix: "check each target, or the one named, over SSH". Leaving it as it is is also fine for a summary.

### Triage

*   [1] [P3] PROPOSE FIX: `crates/cli/src/main.rs` line 95 gives `scope check` an optional target name ("Without it, every target of the scope file"), so README.md line 39 "check each target" describes only the default. The fix is a wording change: "check each target, or the one named, over SSH". The round passed and rule 5 forbids a change after the reviewed head in this step, so the fix goes to `followups.md`.

Final verdict: LGTM
