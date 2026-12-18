# Diff review: TEST-2350

## Round 1

Reviewed head: 95167032a7990b3403257f1ef3ddd3458e89ef06

[P1] docs/runs/m2/README.md:13 (section "The files"): the published record's README says `evidence-000001.jsonl` is "644 lines". The file has 112 lines: `wc -l docs/runs/m2/evidence-000001.jsonl` prints 112, and so does the `m2-record` artifact of run 50405420961, which is byte-identical to the committed file (52 check, 24 intent, 24 outcome and 12 approval lines). 644 looks like the file mode (`-rw-r--r--`) read from an `ls` listing. The README is the one document that tells a reader what the published M2 record holds, so a wrong count about the record is a defect in that acceptance criterion's output. Fix: write "112 lines". Then check the README's other facts against the file again: the caller `runner`, the installation `test-m2`, and the last fingerprint `2927866d...c4579b`. `scripts/verify_chain.py docs/runs/m2` prints that fingerprint, so it is correct.

[P2] docs/tasks/test-2350/egm_lite_checklist.md, "## Known blind spots": four items still carry their `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag even though the text after each one says "Settled:" (QEMU binding `127.0.0.2`/`127.0.0.3`, the 1 ms `ssh_reconnect` timeout, `upload-artifact` with the read-only token, gitleaks on the fingerprint). The `[⏳ ACK]` on the `account_state guest` reverse is in the same state. Fix: drop the tag from each settled item, or mark it verified with its evidence. Keep `[⏳ ACK]` only on the `tcp_connect` item, the one risk that is still accepted and not tested.

[P3] range/scope.toml:4-5: the header comment still says "The machines listen on 127.0.0.1 of the range host only (range/README.md)". Each planted machine now also listens on its own loopback address (127.0.0.2, 127.0.0.3), and range/README.md "Reach the machines" now says "the loopback of the range host". The checklist keeps the file's targets unchanged, which is right. Fix: change only the comment, for example "on the loopback of the range host only; test-m2.sh puts the planted machines' own addresses in a scratch copy".

Checked and found sound:
- range/test-m2.sh covers each part of the M2 pass condition: `fix-closes`, `reverse` (fact equal to its prior value, plan not in `pending`), `health-fails` (`reversed`, `ssh_reconnect` failed with `timeout`, fact restored), `guard-reverse` (no `confirm`, fact changed, then restored within 120 s) and `refused-input`. The not-sendable filter (empty word, blank inside a word, no words) is correct for the forced command `set -f; exec sudo -n ... $SSH_ORIGINAL_COMMAND`. Globbing is off, so the remaining cases arrive word for word.
- `helper/tests/refused_input.sh --list` prints 341 lines, and the normal run passes 356 cases (341 + 15 accepted). The range run's 288 sent plus 53 not sendable also makes 341.
- `scripts/tests/test_check_integration.sh` passes. shellcheck is clean on the five changed shell files. In check-integration.sh, `rm -rf <dir>/m2-record` runs after the `<dir>/run` FAIL setup guard, so "touches nothing" still holds.
- The upload path `${{ runner.temp }}/seawall-range/m2-record` matches the job's `SEAWALL_RANGE_DIR`. `actions/upload-artifact` v7.0.2 (published 2026-10-07) is the newest stable release, and sha `cf430e03...` is its tag.
- `scripts/verify_chain.py docs/runs/m2` exits 0. The values of the range settings file appear nowhere in docs/runs/m2/, the task records or the commit messages. One of the values is a project word, and that word was already in range/ on main.
- The writing audit table covers all five changed user-facing documents and all three skills.

### Triage

*   [P1] docs/runs/m2/README.md, line count of `evidence-000001.jsonl`: PROPOSE FIX. Evidence: `wc -l docs/runs/m2/evidence-000001.jsonl` prints 112. The README now says "112 lines". The other facts hold: the first line has `"installation":"test-m2"` and caller `"user":"runner"`, and `scripts/verify_chain.py docs/runs/m2` prints `verify_chain: OK 2927866ddf3cc787431442662db8cb0ab6978a7da484a2d687b9d91068c4579b`.
*   [P2] egm_lite_checklist.md, "## Known blind spots", tags on settled items: PROPOSE FIX, fixed in this round. The five settled items lose their tag. Only the `tcp_connect` item keeps `[⏳ ACK]`.
*   [P3] range/scope.toml header comment: PROPOSE FIX, fixed in this round. The comment now says the machines listen on the loopback of the range host, and that range/test-m2.sh puts the planted machines' own addresses in a scratch copy. The targets are unchanged.

Final verdict: findings 3

## Round 2

Reviewed head: 5e8445a4a4b86ad7cd6a0732d73a70f823437f2c

[✅ LGTM]

[P3] scripts/check-integration.sh:15-18: the comment that the change rewrapped leaves line 18 at 122 characters ("... before up.sh. A failed up.sh runs down.sh itself once"), while the lines around it wrap near 100. Fix: wrap the comment again so the sentence about the failed up.sh starts on its own line.

Checked and found sound:
- The three findings of round 1 are fixed: docs/runs/m2/README.md says 112 lines, and `wc -l docs/runs/m2/evidence-000001.jsonl` prints 112. Only the `tcp_connect` item of "## Known blind spots" keeps `[⏳ ACK]`, and no `[⚠️ UNVERIFIED]` tag is left. The header comment of range/scope.toml now says "the loopback of the range host" and changes no target.
- Since round 1 (9516703), the only change outside the records folder and Markdown files is the comment in range/scope.toml. Since the CI run's branch head 3a585c3, nothing else changed outside docs/ and Markdown files, so the published record came from the test code at the head.
- range/test-m2.sh covers each part of the M2 pass condition: `fix-closes`, `reverse`, `health-fails` (state `reversed`, `ssh_reconnect` failed with `timeout`, fact restored, plan not in `pending`), `guard-reverse` (no `confirm`, each fact changes and is restored within 120 seconds) and `refused-input`. `read_fact` and `expect` call `fail` outside command substitutions, so a failure ends the test.
- `bash helper/tests/refused_input.sh` passes with 356 cases. `--list` prints 341 lines, which is 356 less the 15 accepted cases, and it matches the 288 sent plus 53 not sendable of the range run.
- `scripts/tests/test_check_integration.sh` passes, with the new cases for a failed test-m2.sh, a failed test-m1.sh that skips test-m2.sh, and the removal of an earlier `<dir>/m2-record/`. shellcheck is clean on the five changed shell files.
- `scripts/verify_chain.py docs/runs/m2` exits 0 and prints the last fingerprint that the README names. The caller in the record is `runner`, as the README says.
- The upload path `${{ runner.temp }}/seawall-range/m2-record` matches the job's `SEAWALL_RANGE_DIR`. Round 1 already reviewed the pin of `actions/upload-artifact`, and this round leaves it unchanged.
- AGENTS.md, README.md, range/README.md, helper/README.md, scripts/README.md and the design sections "Test range", "Milestones" (M2), "9. `range/` (M0)" and "10. `docs/`" match the code. The writing audit table covers all five changed user-facing documents with all three skills.

### Triage

*   [P3] scripts/check-integration.sh:15-18, comment wrap: line 18 is 122 characters long. Goes to followups.md (rule 13). A change now would need another review round.

Final verdict: LGTM
