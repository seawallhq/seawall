# Diff review: TEST-2362

## Round 1

Reviewed head: 5481ccdd5d764cbbb8b5e5407a97d05f9356089e

[✅ LGTM]

Checked: the gateway gate (`helper_decision`, `gate_outcome`, every `gate` caller with its `GateUse`), `health.rs`, the executor gate, `scope.rs` and its embedded-sums test, the test servers, `range/up.sh`, `range/provision.sh`, `range/test-m1.sh`, `scripts/check.sh`, the documents, the HS1, DOC1 and AN1 rules, and the writing audit table (each changed user-facing document has all three skills). `cargo test -p gateway -p executor --locked` passes at the reviewed head. `bash helper/tests/refused_input.sh --list` gives the same bytes as it did at 80ff5fd (341 lines). No dependency is added or updated, only `sha2` is removed, so rule 20 does not apply. `helper/SHA256SUMS` keeps the same bytes after the `Cargo.lock` change, which is what HS1 expects when the helper's dependency graph does not change.

[P3] crates/gateway/src/main.rs:1479-1493: the new `gate_stopped_response` went in between `not_a_finding` and its doc comment. The old line "The response of a `fix_plan` that found no finding for the argument." now opens the doc of `gate_stopped_response`, and `not_a_finding` has no doc. Fix: move that line to sit directly above `fn not_a_finding`.

[P3] range/README.md "How a machine is provisioned" and range/up.sh:342-343 (the comment above `write_files`) say that "a static binary of a few MiB" does not fit the user data. The x86_64 binary that `helper-build` makes is about 570 KiB. Fix: give the real reason, for example that the binary in base64 next to the other files leaves too little room in the 1024 KiB seed, or drop the size claim.

[P3] docs/agents.md, the fix_plan section (about line 614): the sentence before the new paragraph still shows the gate-stop response as `"lines":[]`. The new paragraph, and `gate_stopped_response` with its unit test, say that the response holds one line (state `refused`, reason `helper_too_old`). Fix: show the one-line form, or say that `lines` holds the gate's response line.

### Triage

1. [P3] `crates/gateway/src/main.rs` doc comment of `not_a_finding`: PROPOSE FIX. Confirmed: the line "The response of a `fix_plan` that found no finding for the argument." now sits above the doc of `gate_stopped_response`, and `fn not_a_finding` has no doc. Written to `followups.md`: the round passed and a code change now needs a new round (rule 5).
2. [P3] `range/README.md` and `range/up.sh` size claim: PROPOSE FIX. Confirmed: `range/README.md` line 189 and the comment at `range/up.sh` line 342 say "a static binary of a few MiB". Written to `followups.md` for the same reason.
3. [P3] `docs/agents.md` gate-stop response: PROPOSE FIX. Confirmed: line 614 gives the response as `"lines":[]`, while `gate_stopped_response` answers with one line (state `refused`, reason `helper_too_old`). Written to `followups.md` for the same reason.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 19376200fbee78c9d04f1c2dda168ebf3f789e07

[✅ LGTM]

Scope: the fixes since 5481ccdd (code-review findings [3] to [7] of `docs/tasks/test-2362/code-review.md`), at head 19376200fbee78c9d04f1c2dda168ebf3f789e07.

Checked:
*   `crates/gateway/src/main.rs` 1479-1493: the line "The response of a `fix_plan` that found no finding for the argument." now sits directly above `fn not_a_finding`, and `gate_stopped_response` keeps only its own doc. Comment-only move, no code change.
*   `docs/agents.md` 614: the gate-stop response now shows `"lines":[...]` and says that `lines` holds one gate line with state `refused` and the reason. This matches `gate_stopped_response` (one line, `check` null, `results` empty, `state`, `reason`) and the `helper_too_old` paragraph below it.
*   `helper/install.md` step 3: `sha256sum -c - &&` continued onto the `install` line is valid sh. The pipeline's status is that of `sha256sum`, which exits non-zero on FAILED and on empty input (grep finds no line), so `install` does not run in either case, as the new prose says. The pointer to "Replace a shell helper" now comes before the install block.
*   `range/up.sh` 342 and `range/README.md` 189: the "a static binary of a few MiB" claim is gone from both. The seed stays 16 MiB, and the comment above `mkfs.vfat` still gives the reason for the size.
*   Writing audit: `helper/install.md`, `range/README.md` and `docs/agents.md` each have a record of the fixes for all three skills in "## Writing audit". The audit changed no fact, command or path.
*   `scripts/check_docs.py`: 281 files, 0 problems.
*   The records (`code-review.md` triage, `followups.md`, the checklist "## Code-review fixes" and "## Handoff") match the diff. Contested [1] and [2] are nits recorded under rule 17 and are not raised again.

[P3] docs/designs/check_library.md:995 ("The range seed") still says the seed grows to 16 MiB "because a static helper of a few MiB does not fit the 1024 KiB seed in base64". The fix dropped this claim from `range/up.sh` and `range/README.md` because the x86_64 binary is about 570 KiB, so the design now holds the only copy of the wrong figure. Fix: in a later design edit, give the real reason (the binary in base64 next to the other `write_files` entries leaves too little room in the 1024 KiB seed) or drop the size.

### Triage

1. [P3] `docs/designs/check_library.md` "The range seed" size claim: PROPOSE FIX. Confirmed: line 995 still says that "a static helper of a few MiB" does not fit the 1024 KiB seed in base64, while the x86_64 binary is about 570 KiB. Written to `followups.md`: the round passed and a change after the reviewed head needs a new round (rule 5).

Final verdict: LGTM
