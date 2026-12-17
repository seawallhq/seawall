# Diff review: TEST-2320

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
