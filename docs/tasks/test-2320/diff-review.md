# Diff review: TEST-2320

Note: in the reviewer output of round 4, the OS release of the range host is replaced with the placeholder `<range OS release>`, in backticks, as the coordinator decision on that round asks (the checklist's "Coordinator decisions").

## Round 1

Reviewed head: b55643a37a46c0eb093bf402412798b0548de335

[✅ LGTM]

Reviewed head b55643a37a46c0eb093bf402412798b0548de335, whole task diff against the merge base 082b878.

Checked and found sound: the flat-format parser and value checks of `range/up.sh`; the arming of the `EXIT`, `HUP`, `INT` and `TERM` paths only after `<dir>/run/` exists, so a refused start never deletes an earlier run; the pinned-host-key `ssh` readiness probe with no use of the user's SSH setup; the forwards bound to `127.0.0.1` only; the order of `range/provision.sh` (packages, accounts, permission rule, keys, weaknesses, helper last) against `helper/install.md`; the four planted weaknesses and their clean values against the checklist table and `range/README.md`; `range/scope.toml` and the run copy with filled host keys. `shellcheck range/up.sh range/down.sh range/provision.sh` is clean, and `scripts/check.sh` step 6 picks up `range/*.sh` through `git ls-files '*.sh'`.

Known risks, each settled by the code:
- Package pins: `range/provision.sh` lines 33-58 replace every apt source with the `apt_snapshot` of `range/machines.toml` and pass `Acquire::Check-Valid-Until=false` on each `apt-get` call. Launchpad shows `libde265` `1.0.15-1build3` in noble Release and `1.0.15-1ubuntu0.2` in noble-security, both in `main`, so the single `main` component on Ubuntu suffices.
- `ssh` on Ubuntu 24.04: line 117 uses `systemctl try-reload-or-restart ssh` under `set -eu`, with the `EXIT` trap writing the failure line to `/dev/ttyS0`.
- Console logs: `range/down.sh` lines 86-93 copy `*.console` and `*.qemu.log` to `<dir>/logs/`, `range/up.sh` line 180 prints the path, and `range/README.md` line 64 names it.

Rule 20: the Debian 13 build `20261209-2687` is the newest dated build under `cloud.debian.org/images/cloud/trixie/`, and Ubuntu `release-20261213` is the newest under `cloud-images.ubuntu.com/releases/noble/` on the head's commit date (2026-12-17). The Ubuntu SHA-256 in `range/machines.toml` line 26 equals the published `SHA256SUMS` line.

[P2] `range/down.sh` lines 42-55 and 75-83: each pid file is removed right after `TERM` is sent, before the process is known to be gone. When a machine survives `KILL`, the script exits 1 and keeps `<dir>/run/`, as its header (lines 11-12) promises "so that a second down.sh can try again", but the second run finds no pid file, deletes `<dir>/run/` and prints "the range is stopped" with exit 0 while the process still runs. Fix: remove a pid file only after its process is gone (after `wait_gone` succeeds), or keep the pid files of `$stopping` when exiting 1.

[P2] `range/up.sh` lines 268-287 and 173-183: a machine that was started but has no pid file yet is invisible to `down.sh`. This happens on the "no pid file within 10 seconds" failure path at line 285 (where qemu can still be alive), and when `HUP`, `INT` or `TERM` arrives between the background start and the pid file. The machine then runs on until `SEAWALL_RANGE_LIFETIME` (default 4 hours) on a node that also runs production. Fix: save `$!` (the `setsid`/`timeout` process, which `setsid` execs into because a background job of a non-interactive shell is not a group leader) to `<dir>/run/<name>.launcher.pid`, and have `on_exit` or `down.sh` send `TERM` to it when the qemu pid file is missing; `timeout` forwards the signal to qemu.

[P3] `range/README.md` line 55 says `up.sh` took "about 80 seconds", while the checklist's range facts say 47 to 78 seconds. Use the measured range in both places.

[P3] `range/up.sh` line 114: the `ssh_port` pattern `[1-9][0-9]{3,4}` accepts values up to 99999. A value above 65535 then fails later inside qemu with a less clear message. Fix: also check `[ "$port" -le 65535 ]`.

### Triage

The round passed with no P0 or P1. Every finding is a P2 or P3, and each fix changes a file outside the records folder after the reviewed head, so none is made in this round (rule 5). All four go to `docs/tasks/test-2320/followups.md`.

1.  [P2] `range/down.sh` removes a pid file before its process is gone: PROPOSE FIX, deferred to followups.md. Remove a pid file only after `wait_gone` succeeds.
2.  [P2] `range/up.sh` leaves a started machine with no pid file invisible to `down.sh`: PROPOSE FIX, deferred to followups.md. Save the launcher pid and signal it when the qemu pid file is missing.
3.  [P3] `range/README.md` gives "about 80 seconds" where the checklist gives 47 to 78 seconds: PROPOSE FIX, deferred to followups.md.
4.  [P3] `range/up.sh` accepts an `ssh_port` above 65535: PROPOSE FIX, deferred to followups.md. Add a `-le 65535` check.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: e44fb2d42398a6397d04852b8b71b4bff406434b

[✅ LGTM]

Scope: the fix-diff round (rule 16) on `git diff b55643a37a46c0eb093bf402412798b0548de335` at the reviewed head e44fb2d42398a6397d04852b8b71b4bff406434b. Only the code-review fixes were reviewed: `range/down.sh`, `range/up.sh` and `range/README.md`, plus the matching record entries.

Checked against the code:

*   Fix 1 (`range/down.sh` lines 50-69, 89-108): the loop no longer removes a pid file. On the KILL failure path (line 96) the script exits before `rm -rf "$run"`, so the pid files stay and a second run tries again. A pid file whose process is gone is skipped, and the final `rm -rf` removes it, so a second `down.sh` after a clean stop still exits 0.
*   Fix 2 (`range/up.sh` lines 284-299): `$!` is the `setsid` child. In a non-interactive shell a background job is not a process-group leader, so `setsid` execs `timeout` in place and the pid stays the launcher's. `down.sh` accepts `timeout` or `setsid` for the `launcher` kind. `timeout -k 20` passes TERM on to `qemu-kvm` and kills it 20 seconds later, so a machine with no qemu pid file yet stops.
*   Fix 3 (`range/down.sh` lines 38-48): the argument `seawall-range-<name>` is a separate argv element of both `timeout` and `qemu-kvm` (`-name "seawall-range-$name"`, line 285). So `grep -qxF` on the NUL-split command line matches it exactly, and a reused pid of another process of the user fails the test. The `<name>.launcher` suffix is split off before the name is used, and machine names cannot contain a dot (`[a-z][a-z0-9-]{0,30}`), so the two kinds cannot be confused.
*   Fix 4 (`range/up.sh` lines 138-146): the check uses the same `name = "..."` parsing as step 6 (line 355) and runs before any port check or start. Against the committed `range/scope.toml` it yields the same four sorted name-and-port pairs as `range/machines.toml`.
*   Fix 5 (`range/up.sh` lines 49-53): after the earlier format check, `${lifetime%[smhd]}` is all digits, and `*[!0]*` rejects exactly the all-zero values (`0`, `00s`, `0h`).
*   Fix 6 (`range/up.sh` line 120): the numeric test runs after the regex check, so `-le` always sees an integer.
*   Fix 7 (`range/up.sh` line 209): `head -c 24` reads until it has 24 bytes. Without `pipefail`, the SIGPIPE of `tr` does not change the status of the command substitution.
*   Fix 8 (`range/README.md` line 55): it now matches the measured 47 to 78 seconds in the checklist's range facts.
*   `shellcheck` on both scripts reports nothing.

[P3] `range/README.md` lines 42 and 53: the list of reasons for which `up.sh` refuses to start, and the `SEAWALL_RANGE_MACHINES` row ("for a test with a changed copy"), do not say that a changed machines file must keep the names and ports of `range/scope.toml`. Since fix 4, `up.sh` dies on any other copy. The list also leaves out a zero `SEAWALL_RANGE_LIFETIME` and an `ssh_port` above 65535. Fix: add to the `SEAWALL_RANGE_MACHINES` row that the copy keeps the names and ports of `scope.toml`, or that `scope.toml` must change with it, and add the scope mismatch to the refusals on line 42.

### Triage

The round passed with no P0 or P1. The one finding is a P3 in `range/README.md`, outside the records folder, so its fix after the reviewed head would need a new round (rule 5). It goes to `docs/tasks/test-2320/followups.md`.

1.  [P3] `range/README.md` lines 42 and 53 do not say that a changed machines file must keep the names and ports of `range/scope.toml`, and the refusals leave out a zero `SEAWALL_RANGE_LIFETIME` and an `ssh_port` above 65535: PROPOSE FIX, deferred to followups.md.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 15c31b471c3a406fd79bcb821c9ee3ee8c0b2179

[✅ LGTM]

Change: a (rebase) round after a clean rebase, reviewed at head 15c31b471c3a406fd79bcb821c9ee3ee8c0b2179.

Clean claim, checked in the task worktree:

*   I ran `git range-diff --creation-factor=100 082b878d92f4730432f0af18a188c449019b3939..31d35845adb824a54d93c7dc81667d4a11390897 57453ffde55a14b40d209bc40a1757cf644b3992..15c31b471c3a406fd79bcb821c9ee3ee8c0b2179`. Its output is identical to the given range-diff file.
*   All 9 task commits are paired with `=`. No commit is unpaired, and no pair shows a changed added or removed line or a changed file header line. Both ranges hold 9 commits.
*   The new head in the range-diff, 15c31b4, is the reviewed head and the worktree `HEAD`. No commit follows the rebase.
*   The new base 57453ffde55a14b40d209bc40a1757cf644b3992 is `origin/main` and the merge base of the new head with it. The old base 082b878 is an ancestor of the old head.
*   The last reviewed head e44fb2d42398a6397d04852b8b71b4bff406434b is an ancestor of the old head 31d35845adb824a54d93c7dc81667d4a11390897. `git diff --name-only` between them lists only `docs/tasks/test-2320/code-review.md`, `diff-review.md`, `egm_lite_checklist.md` and `followups.md`, all in the records folder. The old head holds no unreviewed code.

The rebase is clean.

[P3] The new base brings the helper's `apply`, `confirm` and `reverse` modes (`helper/install.md`, "The step types"). The checklist's test plan and its results in `docs/tasks/test-2320/egm_lite_checklist.md` ("Test plan" and "Test plan results") say that `apply x` as `seawall-write` gets exit 64 with "mode not implemented". Those lines record a run against the older helper. With the new helper, `apply x` is refused as an unknown step type, still exit 64 but with another message. The range scripts do not depend on this: `range/up.sh` waits only for `helper_checksum`, and the new helper's `flock` comes from `util-linux`, which both cloud images already ship. A note in the checklist that the result predates the rebase is enough. It is in the records folder and needs no new round.

### Triage

The round passed with no P0 or P1. The rebase is clean.

1.  [P3] The checklist's test plan results record `apply x` exiting 64 with "mode not implemented", a result from the helper before the rebase: PROPOSE FIX, fixed in this round. A note under "Test plan results" in `docs/tasks/test-2320/egm_lite_checklist.md` now says the result predates the rebase and that the new helper refuses `apply x` as an unknown step type, still with exit 64. The note is in the records folder, so it needs no new round (rule 5).

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: b45dc8ec6476edf0d83157230ae21590ccf9f258

[P1] range/README.md lines 30 and 71, and docs/tasks/test-2320/egm_lite_checklist.md lines 20 and 86: the change publishes the owner's home-network address and the range's SSH user (the `user@address` of the owner decision; this finding does not repeat the value). The new base contradicts this. TEST-2328 (3900be8, now on `origin/main`) prepares the repository to go public under `seawallhq`. Its "Test range" target in docs/tasks/test-2328/egm_lite_checklist.md says the section "names no host name and no address of the node". Its "Privacy check" (line 141) records commit 845530f of this branch as a privacy finding. Its "After the merge" (line 88) says the owner removes the address and the SSH user from that commit "before that branch is ever pushed". The rebased task diff still adds both to a tracked document in two places (README prose and the `ssh -N -L ...` example) and to the checklist in two places. If this pull request merges, the address goes onto `main` of a repository that is about to become public. `origin/task/test-2320` already exists (old head 698771d), so earlier commits of the branch, 44edb01 among them, also hold it on `origin` and in the pull request refs. With the new base, the design reads "CI never reaches the owner's first node. The SSH range on the first node is for local and builder runs only", and range/README.md is the only tracked file outside the records that names the node's address. Fix: in range/README.md, replace the user and the address with placeholders such as `<range user>@<range host>` in the prose and in the tunnel example, and say that the owner keeps the real values outside the repository. Do the same in the checklist's "Owner decision" and "Range facts" sections (for example "the owner's homelab first node, reached over SSH"). The repository facts that m0-answers.md needs (`<range OS release>`, CPUs, memory, QEMU, paths) can stay. Then escalate the branch history to the coordinator and the owner, as the TEST-2328 record asks. The address is in pushed commits of `task/test-2320`, so a tree fix alone does not remove it from the branch and the pull request refs before the switch to public. The owner decides whether to rewrite or replace the branch.

[P3] range/README.md lines 71 and 77: the two shell examples contain runs of three spaces (`-L 2202:127.0.0.1:2202   -L 2203...`, `-o BatchMode=yes   -o UserKnownHostsFile=...`). These look like leftovers of removed line continuations. The commands still work, but the examples read as broken. Write each example on one line with single spaces, or use `\` continuations.

### Triage

The round has one P1 and one P3. This is the last round of its kind, so the triage changes no code and records the proposed fixes for the coordinator (rules 6, 15 and 16).

1.  [P1] range/README.md and the checklist name the range node's SSH user and home-network address, which the new base (TEST-2328) says must not reach a repository that goes public: PROPOSE FIX. In range/README.md, replace the user and address with the placeholders `<range user>@<range host>` in the prose and in the tunnel example, and say that the owner keeps the real values outside the repository. In the checklist's "Owner decision" and "Range facts" sections, write "the owner's homelab first node, reached over SSH" instead. Keep the facts that docs/m0-answers.md needs (CPUs, memory, QEMU, paths), in general form. The value is also in pushed commits of `task/test-2320` and in the pull request refs, so a tree fix does not remove it. Escalated to the coordinator and the owner: the owner decides whether to rewrite or replace the branch, as the TEST-2328 record asks.
2.  [P3] The shell examples in range/README.md hold runs of three spaces: PROPOSE FIX, not fixed in this round because the round changes no code. Recorded in docs/tasks/test-2320/followups.md.

Final verdict: findings 1 P1, 1 P3

## Round 5 (decision)

Reviewed head: e106ab8c5111e4ee1711ed7ff962ee57f7c8a54a

[✅ LGTM]

Scope: the fix that the "## Coordinator decisions" entry approved for the P1 of round 4 (rebase), as `git diff b45dc8ec6476edf0d83157230ae21590ccf9f258` at the reviewed head e106ab8c5111e4ee1711ed7ff962ee57f7c8a54a.

Checks done:

*   `git grep -n -E "192\.168\.1\.2|seawall-range@|localhost\.localdomain|/srv/seawall-range" e106ab8c5111e4ee1711ed7ff962ee57f7c8a54a` finds nothing. A wider grep (`rhel`, `10.1`, `first node`, `Kubernetes`, `pgrep -u seawall-range`) finds no address, SSH user, host name, OS release or range folder of the node in range/ or docs/tasks/test-2320/. The remaining `seawall-range` hits are guest paths (`/var/lib/seawall-range`, `00-seawall-range.conf`) and the console marker, not the node's user.
*   range/up.sh and range/down.sh have no default folder. Each takes `SEAWALL_RANGE_DIR` from the environment, or else from the last `SEAWALL_RANGE_DIR=` line of `range/local.env` next to the script, and dies with a one-line reason when it is empty. The absolute-path check still follows. The failure path of up.sh calls down.sh with `SEAWALL_RANGE_DIR=$dir`, so a folder read from `local.env` reaches down.sh too. shellcheck passes on both scripts.
*   `.gitignore` lists `/range/local.env`. range/README.md has the "Local settings" section, the placeholders `<range user>@<range host>` and `<range dir>`, and the variables table row "None: required". The tunnel example uses `"$SEAWALL_RANGE_USER@$SEAWALL_RANGE_HOST"`.
*   The P3 of round 4 (followups item 7) is fixed: both shell examples are on one line with single spaces.
*   The records (checklist "Owner decision" and "Range facts", the spec-review triage, the diff-review round 4 output with its note at the top of the file) use placeholders and general facts. `scripts/check_docs.py` reports 0 problems.
*   No history rewrite, as the decision says.

[P3] range/up.sh lines 23-26 and range/down.sh lines 21-24: the `local.env` reader takes the value after `SEAWALL_RANGE_DIR=` as it is. A line written as `export SEAWALL_RANGE_DIR=...`, or a file with CRLF line ends, is not read or gives a path with a trailing carriage return, which the absolute-path check accepts. The README states the `NAME=value` form with no quotes, so this is only a sharper error. Fix: strip a trailing `\r` in the `sed` expression, or say in "Local settings" that the file uses Unix line ends.

[P3] range/README.md line 24 ("RHEL and its rebuilds") and the reviewer output of spec-review.md round 1 ("RHEL has no SeaBIOS") name the node's OS family, though not its release. The decision asks to remove the OS release only, so this stays within it. Leave it, or write "some distributions" if the owner wants no hint of the family.

### Triage

The round has no P0 or P1 and two P3 findings.

1.  [P3] The `range/local.env` reader in range/up.sh and range/down.sh takes an `export` line or a CRLF line end as it is: recorded in docs/tasks/test-2320/followups.md as item 8, because the fix is outside the records.
2.  [P3] range/README.md and the round 1 reviewer output of spec-review.md name the range node's OS family: recorded in docs/tasks/test-2320/followups.md as item 9. The decision covers the OS release only.

Final verdict: LGTM

## Round 6 (rebase)

Reviewed head: e667a0e6719dc4c8abf5c1e7957c102df69887ed

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 13 task commits with no changed added or removed line and no changed file header line.

*   Old base: 3900be8b788faa20978cae9ac949db6db3b5fb45
*   Old head: b4e6d8e3d66e7a876209545ef61285bd26574968
*   New base: 3ab0a5f969ea06ecd7f33efba7ad8c6f49034154
*   New head: e667a0e6719dc4c8abf5c1e7957c102df69887ed
*   Last reviewed head: e106ab8c5111e4ee1711ed7ff962ee57f7c8a54a
*   Range-diff file: rebase-clean-test-2320-round-6.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  2eb10ea =  1:  d42b308 docs: checklist of TEST-2320
     2:  09d09c4 =  2:  7396a3b docs: triage of spec review round 1 of TEST-2320
     3:  d24a9c4 =  3:  948cba6 docs: triage of spec review round 2 of TEST-2320
     4:  44edb01 =  4:  dd52374 feat: test range of TEST-2320
     5:  be0ba81 =  5:  c46ec84 docs: triage of diff review round 1 of TEST-2320
     6:  ccc04bd =  6:  dadf045 docs: code review of TEST-2320
     7:  6bb9020 =  7:  abf52dc fix: code-review fixes of TEST-2320
     8:  f739789 =  8:  ad2a53f docs: triage of diff review round 2 (fix-diff) of TEST-2320
     9:  26047a0 =  9:  2af4fc1 docs: code-review tail of TEST-2320
    10:  b45dc8e = 10:  20fd79b docs: triage of diff review round 3 (rebase) of TEST-2320
    11:  8ed28a8 = 11:  52999c0 docs: triage of diff review round 4 (rebase) of TEST-2320
    12:  e106ab8 = 12:  a6f9666 fix: keep the range node's address, user and folder out of tracked files in TEST-2320
    13:  b4e6d8e = 13:  e667a0e docs: diff review round 5 (decision) of TEST-2320
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
