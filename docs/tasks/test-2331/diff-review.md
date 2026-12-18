# Diff review: TEST-2331

## Round 1

Reviewed head: 1beb4c50d3ba805956f2f59b2415e772b29d60bb

[✅ LGTM]

Reviewed head: 1beb4c50d3ba805956f2f59b2415e772b29d60bb, whole task diff against the base 3dab3c16ce52301c34e0f825c9ffebc016ad9d83.

What I checked:

*   `docs/agents.md` against `crates/cli/src/main.rs`, `crates/gateway/src/main.rs`, `crates/gateway/src/read.rs` and `scripts/verify_chain.py`: the five commands, every option and default (`DEFAULT_*`), the JSON fields (`installation`, `read_key`, `write_key`, `dir`, `files`, `anchor`, with `error`, `detail` and `fingerprint` filled by `json_line`), the CLI reasons (`unknown_user`, `already_initialised`, `io_error`, `record_io`, `record_malformed`, `record_broken`, `export_exists`, `gateway_unreachable`, `bad_response`), the exit codes, the 60 s write and 660 s read timeouts and the 1 MiB response cap of `scope check`, the `init` case that exits 0 with `detail` set and an unknown fingerprint, the ten operations and `APPROVER_ONLY`, the refusal order of `decide`, `scope_file_invalid`, `not_in_scope`, `record_failed` without a fingerprint, the empty-scope response, the states and reasons of `check_targets` and `ReadError::reason`, the 10 s and 30 s SSH timeouts, `MAX_LINE`, `LINE_TIMEOUT`, `WRITE_TIMEOUT`, `MAX_CONNECTIONS` and `MAX_CONNECTIONS_PER_USER`, and the output lines and exit codes of `verify_chain.py` (argparse usage errors exit 2). I found nothing in the document that the code lacks, and nothing in the code that the document leaves out.
*   The agent limits match the design ("Vocabulary", "Processes on the tool's machine"): the approver is a person, and the agent's user goes in the operators group only.
*   The READMEs name real files: `read_all`, `record_files` and `verify_chain` in `crates/evidence/src/lib.rs`, a sample of seven lines in two files, the package names `cli`, `evidence` and `gateway`, the `seawall-gatewayd` arguments and defaults of `parse_args`, the helper modes and the `sudoers.d/seawall` split, and the last line and root guard of `helper/tests/refused_input.sh`. I ran `cargo test -p cli --locked`, `bash helper/tests/refused_input.sh` and `bash scripts/tests/test_verify_chain.sh` as written, and all three pass.
*   `llms.txt` links exactly the files of `git ls-files '*.md'` outside `docs/tasks/` and `.claude/`, and each one exists. `scripts/check_docs.py` passes. `CLAUDE.md` holds no rule, only pointers. No AI attribution in the new files (rule 10).
*   The writing audit has an entry for each new or changed user-facing document and each of the three skills, `llms.txt` included. The edits it records change no fact. `followups.md` holds the `--json` follow-ups that the Macro task asks for, and "Output for people only" in `docs/agents.md` names them.
*   The design changes add only the new files to "1. Repository root (M0)", the folder sections and "10. `docs/`". No dependency, gate file or code changes.

Findings:

*   [P3] `docs/agents.md`, "Requests and responses", the refusal list: item 3 puts a `scope_check` whose `target` is not a string under `malformed_request` at step 3, but `decide` in `crates/gateway/src/main.rs` checks the `target` only after `unknown_operation` and `not_allowed`. Every role can run `scope_check`, so no caller sees a difference today. Fix: move that sentence after the list, as "A `scope_check` with a `target` that is not a string, `null` included, is `malformed_request` after these checks."
*   [P3] `docs/agents.md`, "The scope_check operation", the `unreachable` row: the gateway also gives `unreachable` when it cannot start the SSH runtime (`ReadError::Unreachable` in `Gateway::scope_check`). Fix: add "or a failure to start the SSH client" to the row, or leave it, since an agent treats it the same.

### Triage

*   [P3] `docs/agents.md`, the refusal list, the place of a `scope_check` with a `target` that is not a string: PROPOSE FIX, deferred. The reviewer confirms that no caller sees a difference today, and the round passed, so a change to `docs/agents.md` now would need a new round (rule 5). Written to `followups.md`.
*   [P3] `docs/agents.md`, the `unreachable` row of `scope_check`: PROPOSE FIX, deferred. An agent treats both causes the same, and a change now would need a new round (rule 5). Written to `followups.md`.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 104d68691e16865da20e74a599437841f5c3eabb

[✅ LGTM]

Reviewed head: 104d68691e16865da20e74a599437841f5c3eabb, fix-diff round against the last reviewed head 1beb4c50d3ba805956f2f59b2415e772b29d60bb (the code-review fixes only).

What I checked:

*   `docs/agents.md`, "Check your own work", step 4: it now tells the agent to run `seawall evidence export <dir>` first and to run `scripts/verify_chain.py --anchor <file> <dir>` on that copy. This answers the finding in `docs/tasks/test-2331/code-review.md`. The step no longer offers the live record.
*   The copy is a safe input for the verifier. In `crates/cli/src/main.rs`, `evidence_export` calls `copy_and_verify`. When the first copy fails, it empties the folder, waits `RETRY_DELAY` (100 ms) and copies once more. When the second copy fails too, it removes the folder and returns the record reason. A copy that exists after an export that exited 0 has passed the chain check, so it cannot end in a half-written line.
*   The reason the step gives is true to the code. `scripts/verify_chain.py` reads the folder once. The record reader in `crates/evidence/src/lib.rs` gives `no line feed at the end` for a last line with no line feed, and the verifier gives the same error.
*   The step agrees with the rest of the page. The command table (line 26) and the "seawall evidence export" section (lines 122-132) use the same `<dir>` argument and the reason `export_exists` for a folder that exists. Step 2 still runs `seawall evidence verify` on the live record, and that is correct because `verify_twice` retries.
*   Records: the checklist has a "Code-review fixes" section that names the fix and links `code-review.md`. `code-review.md` holds the skill output and its triage. `followups.md` adds the two P3 findings of round 1. No file outside `docs/agents.md` and the records folder changed. No dependency or gate file changed.

Findings: none.

### Triage

None: the round has no findings.

Final verdict: LGTM
