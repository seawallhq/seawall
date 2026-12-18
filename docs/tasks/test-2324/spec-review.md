# Spec review: TEST-2324

## Round 1

[✅ LGTM]

[P2] Targets, `scripts/tests/test_packaging.sh`: the test checks that the gateway's `--record` equals `record_dir` and that `--socket` is `/run/seawall/gateway.sock`, but not that the unit's `StateDirectory=seawall/record` and `RuntimeDirectory=seawall` give those same folders. Under `ProtectSystem=strict` only the state and runtime folders are writable, so a later change of `record_dir` and `--record` without `StateDirectory=` leaves the gateway unable to write its record, and the test still passes. Fix: also check that `/var/lib/` + the `StateDirectory=` value equals `record_dir`, that `/run/` + the `RuntimeDirectory=` value is the folder of the `--socket` path, and the same for the executor unit's `RuntimeDirectory=seawall-executor` and its `--socket`.

[P2] Targets, `docs/install.md` and `README.md`: both say "it gets the writing audit" but the plan does not name the three skills (better-writing, no-ai-slop in detect mode then edit, humanizer, in that order) or the `## Writing audit` section of the checklist with an entry per document and skill (AGENTS.md rule 18). Fix: state that plan in the two target lines, or in one line under the Test plan.

[P3] Targets, `docs/install.md`: `seawall init` sets the owners of the key folders and files to `seawall-gw` and `seawall-exec`, so it must run as root. Fix: have the step say `sudo seawall init` (and `sudo` for the other steps that write under `/etc`, `/usr/local/bin` and `/var/lib`).

[P3] Targets, `docs/designs/seawall.md`: CUJ 1 ("Install and first check") starts at `seawall init` and names only `helper/install.md`. Fix: when the design changes, let CUJ 1 name `docs/install.md` for the tool's machine, so the journey and the new document agree.

### Triage

1.  [P2] The test does not tie `StateDirectory=` and `RuntimeDirectory=` to `record_dir` and the socket paths. PROPOSE FIX: the `scripts/tests/test_packaging.sh` target now checks `/var/lib/` plus the gateway's `StateDirectory=` against `record_dir`, and `/run/` plus each unit's `RuntimeDirectory=` against the folder of its `--socket`. Applied to the checklist.
2.  [P2] The writing audit plan does not name the skills or the record. PROPOSE FIX: a Test plan line names better-writing, no-ai-slop (detect, then edit) and humanizer, in that order, and the `## Writing audit` entries per document and skill; the two target lines point to it. Applied to the checklist.
3.  [P3] `seawall init` sets owners, so it needs root. PROPOSE FIX: the `docs/install.md` target says `sudo seawall init` and `sudo` for the steps that write under `/etc`, `/usr/local/bin` and `/var/lib`. Applied to the checklist.
4.  [P3] CUJ 1 names only `helper/install.md`. PROPOSE FIX: a new target lets CUJ 1 name `docs/install.md` for the tool's machine, and the design sections line of the header names CUJ 1. Applied to the checklist.

No follow-ups: every finding was a trivial checklist fix.

Final verdict: LGTM
