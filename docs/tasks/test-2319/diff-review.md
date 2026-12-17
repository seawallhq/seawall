# Diff review: TEST-2319

## Round 1

Reviewed head: 1c7249dade2bede655b0c7f5c490dd813b7f351e

[✅ LGTM]

Reviewed head 1c7249dade2bede655b0c7f5c490dd813b7f351e against the merge base 082b878. I read `helper/seawall-helper` in full, `helper/tests/refused_input.sh`, the `scripts/check.sh` step and the doc changes. `bash helper/tests/refused_input.sh` passes (324 cases) and `shellcheck` is clean for the three scripts. The input rules, the order of `apply`, the lock, the guard and its cancel, the saved states and the restore of each step type match the checklist. The exit codes 0, 1, 2 and 64 match `helper/install.md` and the design. The test covers every case of the design's refused-input list and of the checklist. The change adds no dependency, so rule 20 does not apply.

[P2] `docs/designs/seawall.md` "The helper" (the paragraph on the lock, the sentence "`confirm` stops the timer and its service, which also ends a reverse that the timer started and that still waits for the lock") and `helper/seawall-helper` `confirm()`. That holds only when `confirm` gets the lock first. `confirm` takes the lock before it stops anything, so when the timer's reverse started waiting first, `confirm` waits behind it, the reverse runs, and `confirm` exits 1 "no applied step". The checklist section "Step commands and the guard" records both orders. Fix: add one sentence to the design (and to the `confirm` bullet in `helper/install.md`): a `confirm` that gets the lock after a waiting reverse exits 1, because the reverse ran.

[P2] `helper/seawall-helper` `confirm()`. When the timer's reverse already ran and failed with exit 2 (the restore failed, so the saved state stays and the target is part restored), the timer and service are unloaded (`--collect`). A later `confirm` then finds the saved state and no unit, and exits 0. The tool reads that as "the step stays", but the target is in an unknown state. The checklist specifies this ("a plan with no timer is confirmed too"), so this is not a defect of the change. Fix in a later task: leave a marker in the saved state when a reverse fails, and make `confirm` exit 2 when it finds one. Or the executor reads the step's fact again after `confirm`.

[P3] `helper/seawall-helper` `apply()`, the creation of `/var/lib/seawall-target` before `take_lock`. Two first-time `apply` runs at the same time can both see no directory, and the second `mkdir` fails with exit 1 "cannot create". Fix: after a failed `mkdir`, check `[ -d "$state_dir" ]` again before `quit`, or use `mkdir -p` and then check the type.

[P3] `helper/seawall-helper` `apply()`, the `systemd-run` failure path. When `systemd-run` exits non-zero after it created the timer (for example, a D-Bus timeout), `apply` removes the saved state and exits 1, but a loaded `seawall-reverse-<plan id>.timer` can stay. Its reverse later exits 1 and changes nothing, and a retry of the same plan id is refused because the timer is loaded. Fix: call `stop_unit "seawall-reverse-$plan_id.timer"` before `quit 1` on that path.

### Triage

1.  [P2] `confirm` behind a waiting reverse: PROPOSE FIX in a later task. The behavior matches the checklist section "Step commands and the guard"; only the wording of the design and `helper/install.md` is incomplete. Rule 5 forbids a change outside the records folder in this step, so it goes to `followups.md`.
2.  [P2] `confirm` after a failed reverse exits 0: PROPOSE FIX in a later task, as the reviewer says. Written to `followups.md`.
3.  [P3] concurrent first-time `mkdir` of the state folder: PROPOSE FIX in a later task. Written to `followups.md`.
4.  [P3] a loaded timer left after a failed `systemd-run`: PROPOSE FIX in a later task. Written to `followups.md`.

Final verdict: LGTM
