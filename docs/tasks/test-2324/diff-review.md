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

## Round 2 (fix-diff)

Reviewed head: 34f3d6d92532e89c01f3bb326d3e091659be1632

[✅ LGTM]

Fix-diff round of `git diff 70a502cf51d2c0a432449cb66d945f47f681c839` at head 34f3d6d92532e89c01f3bb326d3e091659be1632. Only the fixes were reviewed: the AGENTS.md line, the two changes to scripts/tests/test_packaging.sh, and the records.

Code-review triage item 1 (tomllib needs Python 3.11): scripts/tests/test_packaging.sh lines 17-19 now run `python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'` before the tomllib heredoc. `sys.exit(True)` exits 1 and `sys.exit(False)` exits 0, so the guard is correct. A missing python3 also falls into the `fail` branch with the shell's error text in the message. I ran the test with `PATH=/usr/bin:/bin` (macOS python3 3.9.6): it prints `test_packaging: FAIL python3 is Python 3.9.6, and this test needs Python 3.11 or later for tomllib` and exits 1. With Python 3.15.3 it prints `test_packaging: PASS`. CI pins Python 3.15.3 in .github/workflows/ci.yml, which meets the new minimum. AGENTS.md "Before you begin" now names Python 3.11 or later, consistent with the test. docs/evidence-schema.md still says the verifier needs Python 3.9 or newer; that statement is about scripts/verify_chain.py alone and stays true.

Code-review triage item 4 (`--read-key` pattern): the pattern now ends in `'`, and packaging/seawall-gatewayd.service line 20 ends its ExecStart= with `--read-key /var/lib/seawall/keys/gw/read'`, so the test passes and a longer key path such as `gw/read.old` no longer matches.

Records: code-review.md, followups.md and the checklist's "## Code-review fixes" section match the change. Items 2 and 3 are deferred to followups.md as nits. shellcheck on the test is clean, and scripts/check_docs.py reports 0 problems.

### Triage

None: the round raised no findings.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: a0a974458e298f2524461f384a4e34c36019e926

[✅ LGTM]

Clean rebase check, at the reviewed head a0a974458e298f2524461f384a4e34c36019e926:

- I reran git range-diff --creation-factor=100 3dab3c16ce52301c34e0f825c9ffebc016ad9d83..b48479659cf6989766e918c940ae45c977ce0931 8a0f5690ce0ee16bdfdf5d8fccd935fe79b576ca..a0a974458e298f2524461f384a4e34c36019e926 in the worktree. Its output is the same as the round's range-diff file.
- All 8 task commits pair as "=". No commit is unpaired, and no pair shows a changed added or removed line, a changed file header line, a changed hunk header or a changed context line.
- Both ranges have 8 commits. The merge base of the new head and the new base is 8a0f5690ce0ee16bdfdf5d8fccd935fe79b576ca, and the worktree HEAD is a0a974458e298f2524461f384a4e34c36019e926, the new head, so no commit follows the rebase.
- The last reviewed head 34f3d6d92532e89c01f3bb326d3e091659be1632 is an ancestor of the old head b48479659cf6989766e918c940ae45c977ce0931. git diff --name-only between them lists only docs/tasks/test-2324/code-review.md, docs/tasks/test-2324/diff-review.md and docs/tasks/test-2324/egm_lite_checklist.md, all in the records folder. The old head holds no unreviewed code.
- The commit that main gained (8a0f569, merge.sh and its test, AGENTS.md, the task skill and the records of test-2332) touches none of the task's files under packaging/ or docs/install.md.

No findings.

### Triage

None: the round raised no findings.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: a625cda51382301700153a5826610d79eb0e48e8

[✅ LGTM]

Rebase round, reviewed head a625cda51382301700153a5826610d79eb0e48e8.

Clean-claim check:

- I ran `git range-diff --creation-factor=100 8a0f5690ce0ee16bdfdf5d8fccd935fe79b576ca..3d860b9c404fa2c29d5a9e907144bced15568f9b be2caea71e6bbace6d0afddf4bd4b447f73e3c64..a625cda51382301700153a5826610d79eb0e48e8` in the worktree. Its output matches the range-diff file; the only difference is the trailing newline.
- All 9 task commits pair as `=`. No commit is unpaired, and no pair shows a changed added or removed line, a changed file header, or a changed context line.
- The new head a625cda51382301700153a5826610d79eb0e48e8 is the reviewed head, and it is the worktree's HEAD. No commit comes after the rebase.
- The new base be2caea71e6bbace6d0afddf4bd4b447f73e3c64 is `origin/main` and the merge base of HEAD. The old base 8a0f5690ce0ee16bdfdf5d8fccd935fe79b576ca is an ancestor of the new base.
- The last reviewed head a0a974458e298f2524461f384a4e34c36019e926 is an ancestor of the old head 3d860b9c404fa2c29d5a9e907144bced15568f9b. `git diff --name-only` between them lists only `docs/tasks/test-2324/diff-review.md` and `docs/tasks/test-2324/egm_lite_checklist.md`, both in the records folder. The old head holds no unreviewed code.

Main moved by TEST-2331 (agent documentation: `CLAUDE.md`, `llms.txt`, `docs/agents.md`, folder READMEs, and file-list entries in `docs/designs/seawall.md`). None of these changes touches the packaging files, `docs/install.md`, the design's "8. packaging" section, or a gate file, so the task's change still stands on the new base.

No findings.

### Triage

None: the round raised no findings.

Final verdict: LGTM
