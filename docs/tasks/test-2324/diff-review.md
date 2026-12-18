# Diff review: TEST-2324

## Round 1

Reviewed head: 70a502cf51d2c0a432449cb66d945f47f681c839

[✅ LGTM]

Reviewed head 70a502cf51d2c0a432449cb66d945f47f681c839 against the checklist, the Macro task TEST-2324 and the design sections the checklist names. Both acceptance criteria hold. packaging/config.toml has the guard delay (300), the plan expiry (86400), the record folder and the record file size (16777216, the gateway's RECORD_FILE_BYTES). docs/install.md gives the layout of "8. `packaging/` (M0)", with the runtime folders added. The unit arguments match crates/gateway/src/main.rs (`--socket`, `--record`, `--installation <id>`, `--scope`, `--read-key`), and the paths match the defaults of `seawall init` and DEFAULT_SOCKET in crates/cli/src/main.rs. Ownership and modes work out: the gateway runs as uid seawall-gw, so it can read keys/gw/read (0600, owner seawall-gw), even with Group=seawall-operators. StateDirectory= and RuntimeDirectory= keep the record folder and the socket folder writable under ProtectSystem=strict. The gateway uses russh, not an ssh binary, so it needs no ~/.ssh under the read-only home. The executor socket move appears in every place that names it: the design diagram, section 8, the unit and the layout table. I ran scripts/tests/test_packaging.sh (PASS), shellcheck on it (clean) and scripts/check_docs.py (0 problems). The writing audit records an entry for each changed user-facing document and each of the three skills. The remaining [⏳ ACK] covers the executor's arguments. The unit is documented as "do not install before M2", and the M2 task owns the arguments, so the ACK is accepted.

[P3] scripts/tests/test_packaging.sh lines 43-49: the drift test ties the gateway's `--read-key` to the path that `seawall init` writes, but does not check the executor unit's `--write-key /var/lib/seawall/keys/exec/write` against init's `<keys>/exec/write`. Fix: add one `case` check on the executor's ExecStart= for `--write-key /var/lib/seawall/keys/exec/write`, or leave it to the M2 executor task, which changes that unit anyway.

[P3] packaging/seawall-gatewayd.service line 20: `read -r id < /etc/seawall/installation` returns non-zero when the file has no final line feed. A hand-written identifier file with no line feed would make the start fail even though `id` is set. `seawall init` always writes the line feed, so this only matters for a file written by hand. Fix (optional): `{ read -r id || [ -n "$$id" ]; } < /etc/seawall/installation`, or note in docs/install.md that only `seawall init` writes the file.

### Triage

1.  [P3] The drift test does not check the executor unit's `--write-key` against the path that `seawall init` writes. PROPOSE FIX, deferred: written to followups.md. The M2 executor task changes that unit and its arguments, and the round passed, so no change outside the records folder now (rule 5).
2.  [P3] `read -r id` fails on an identifier file with no final line feed. PROPOSE FIX, deferred: written to followups.md. `seawall init` always writes the line feed, so only a hand-written file is affected.

Final verdict: LGTM
