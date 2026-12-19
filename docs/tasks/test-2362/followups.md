# Follow-ups: TEST-2362

*   [P3] From diff review round 1: `crates/gateway/src/main.rs`, the new `gate_stopped_response` went in between `not_a_finding` and its doc comment. The line "The response of a `fix_plan` that found no finding for the argument." now opens the doc of `gate_stopped_response`, and `not_a_finding` has no doc. Fix: move that line to sit directly above `fn not_a_finding`.
*   [P3] From diff review round 1: `range/README.md` "How a machine is provisioned" and the comment above `write_files` in `range/up.sh` say that "a static binary of a few MiB" does not fit the user data. The x86_64 binary that `helper-build` makes is about 570 KiB. Fix: give the real reason, for example that the binary in base64 next to the other files leaves too little room in the seed, or drop the size claim.
*   [P3] From diff review round 1: `docs/agents.md`, the `fix_plan` section, still shows the gate-stop response as `"lines":[]`. `gate_stopped_response` and its unit test answer with one line (state `refused`, reason `helper_too_old`). Fix: show the one-line form, or say that `lines` holds the gate's response line.

The three findings above are fixed by the code-review fixes [3], [4] and [5] of `code-review.md`. See "## Code-review fixes" in `egm_lite_checklist.md`.

*   [P3] From diff review round 2 (fix-diff): `docs/designs/check_library.md` "The range seed" still says that the seed grows to 16 MiB because "a static helper of a few MiB does not fit the 1024 KiB seed in base64". The x86_64 binary is about 570 KiB, and `range/up.sh` and `range/README.md` no longer make this claim. Fix: in a later design edit, give the real reason (the binary in base64 next to the other `write_files` entries leaves too little room in the 1024 KiB seed) or drop the size.
