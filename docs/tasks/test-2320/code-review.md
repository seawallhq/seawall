# Code review: TEST-2320

Note: the `code-review` skill was run with the Skill tool as `code-review medium 10` on pull request #10, head `085a3cc9b3cd89d11da94719cb9a12f376962add`. The skill ran forked, and the Skill tool returned no review text. The output below is the forked run's own final reply, copied verbatim from that run's transcript, not a second run. The instructions that the forked run received name the high-effort procedure ("high effort → 4 inline angles (bugs + conventions) → dedup (no verify) → ≤10 findings"), although level medium was requested. The output holds no local absolute paths, so no path was replaced.

## Output

```json
[
  {
    "file": "range/down.sh",
    "line": 54,
    "summary": "If a machine is still running after KILL, a second down.sh run reports the range stopped while that qemu-kvm keeps running. Each pid file is removed right after TERM is sent, before anyone knows the process is gone. So when down.sh exits 1 and keeps <dir>/run/ \"so that a second down.sh can try again\", the next run finds no pid file, deletes <dir>/run/ and exits 0. Fix: remove a pid file only after wait_gone confirms its process is gone, or keep the pid files of $stopping when exiting 1.",
    "failure_scenario": "A qemu-kvm stuck in uninterruptible I/O survives TERM and KILL. down.sh exits 1. The operator runs down.sh again: no pid files are left, it prints 'the range is stopped' and exits 0, and a planted VM that accepts password logins keeps running on the production node until SEAWALL_RANGE_LIFETIME (4h).",
    "severity": "important"
  },
  {
    "file": "range/up.sh",
    "line": 283,
    "summary": "down.sh cannot see a machine that was started but has no pid file yet, so the cleanup leaves it running. up.sh dies when no pid file appears within 10 seconds, and HUP, INT or TERM can arrive between the background start at line 268 and the pid file. In both cases on_exit runs down.sh, which finds only pid files. Fix: save $! (the setsid/timeout process) to <dir>/run/<name>.launcher.pid, and have down.sh TERM it when the qemu pid file is missing.",
    "failure_scenario": "On a loaded host, qemu-kvm takes more than 10 seconds to write -pidfile. up.sh dies, and down.sh stops the other machines and deletes <dir>/run/ while this qemu boots on, until the 4h lifetime. Its overlay and seed files have already been deleted.",
    "severity": "important"
  },
  {
    "file": "range/down.sh",
    "line": 31,
    "summary": "down.sh can kill a VM that does not belong to the range. is_range_qemu accepts any qemu-kvm or qemu-system-x86_64 process of the same uid. It does not check that the process is this run's machine, for example by '-name seawall-range-<name>' or by the '-pidfile <run>/<name>.pid' argument in its cmdline. A stale pid file, such as one left after the SEAWALL_RANGE_LIFETIME timeout killed qemu, can point at a reused pid. Fix: also require the cmdline to contain '-name' 'seawall-range-<name>' or the run's pidfile path.",
    "failure_scenario": "A range machine dies by timeout(1) and leaves its pid file. Later the pid is reused by another qemu-kvm of the same user. down.sh sends it TERM and then KILL. This breaks the AGENTS.md lesson 'Keep tests away from ... virtual machines outside their own names'.",
    "severity": "important"
  },
  {
    "file": "range/up.sh",
    "line": 345,
    "summary": "With a changed machines file, the run's scope file does not match the machines that were started, or the whole run fails at the end. up.sh reads SEAWALL_RANGE_MACHINES for names and ports but builds <dir>/run/scope.toml from the fixed range/scope.toml. A machines copy with other names makes the awk fail after every machine is ready, which tears the range down. A copy with other ports writes a scope file with the wrong ports. Fix: generate the run's scope file from the parsed machines (name, ssh_port, host key), or check before start that scope.toml lists the same names and ports.",
    "failure_scenario": "The README offers SEAWALL_RANGE_MACHINES for tests with a changed copy. A copy that renames a machine to 'debian-extra' gets all four VMs ready, then fails with 'no host key for target debian-planted', exits 1 and stops everything.",
    "severity": "important"
  },
  {
    "file": "range/up.sh",
    "line": 296,
    "summary": "SEAWALL_RANGE_TIMEOUT is not a hard limit: up.sh can wait minutes past it. Each pass of the wait loop runs one ssh per pending machine, each with up to 30 s (timeout 30, ConnectTimeout=10). The deadline is checked only after a full pass. Fix: check the deadline before each ssh, and cap the ssh timeout at the time left.",
    "failure_scenario": "With SEAWALL_RANGE_TIMEOUT=5 and four machines whose sshd accepts TCP but stalls during boot, one pass can take about 120 s before the deadline is checked.",
    "severity": "nit"
  },
  {
    "file": "range/up.sh",
    "line": 46,
    "summary": "SEAWALL_RANGE_LIFETIME=0 passes the duration check and turns the fallback limit off. timeout(1) treats a duration of 0 as no timeout, so the machines run with no limit. The same holds for 0s, 0h and similar. Fix: reject a lifetime of zero, for example with an extra case pattern '0*[smhd]|0*'.",
    "failure_scenario": "SEAWALL_RANGE_LIFETIME=0 range/up.sh runs, and the VMs never stop on their own if down.sh is forgotten. The README promises that 'each machine stops after it'.",
    "severity": "nit"
  },
  {
    "file": "range/up.sh",
    "line": 114,
    "summary": "up.sh accepts an ssh_port above 65535. The pattern [1-9][0-9]{3,4} allows values up to 99999, and such a value fails later inside qemu with a less clear message, after other machines have started. Fix: also check [ \"$port\" -le 65535 ].",
    "failure_scenario": "ssh_port = 70000 passes validation. qemu rejects the hostfwd, no pid file appears, and up.sh dies after 10 s with a misleading 'wrote no pid file' message.",
    "severity": "nit"
  },
  {
    "file": "range/up.sh",
    "line": 193,
    "summary": "Password generation can fail on a short read. dd bs=24 count=1 reads from a pipe, and one read(2) can return fewer than 24 bytes. The check then dies with 'the generated password is not valid'. Fix: use 'head -c 24' instead of dd, or dd with iflag=fullblock.",
    "failure_scenario": "tr flushes a partial chunk, dd's single read returns 10 bytes, and up.sh aborts with a confusing validation error after it created <dir>/run/.",
    "severity": "nit"
  },
  {
    "file": "range/README.md",
    "line": 55,
    "summary": "The README timing does not match the measurement. It says up.sh took 'about 80 seconds', while the checklist's range facts say 47 to 78 seconds. Fix: give the measured range in both places.",
    "failure_scenario": "A reader of the README gets a figure that does not match the recorded measurement in docs/tasks/test-2320/egm_lite_checklist.md.",
    "severity": "nit"
  }
]
```

## Triage

Every finding was checked against `range/up.sh`, `range/down.sh`, `range/README.md` and `range/scope.toml` at the reviewed head.

1.  `range/down.sh` line 54, important: fix. Confirmed. Line 54 removes each pid file right after `TERM`, before `wait_gone` confirms the process is gone, so the "second down.sh can try again" promise of lines 11-12 does not hold. Diff review round 1 filed this as a P2 follow-up (item 1 of `followups.md`). The code review rates it important, so it is fixed now: keep the pid files of processes that are still in `$stopping` when down.sh exits 1.
2.  `range/up.sh` line 283, important: fix. Confirmed. A machine started at line 268 whose pid file does not appear within 10 seconds, or a signal before the pid file appears, leaves a qemu-kvm that `down.sh` cannot see. Diff review round 1 filed it as P2 (item 2 of `followups.md`). Fix: record `$!` as a launcher pid file and have `down.sh` stop the launcher when the qemu pid file is missing.
3.  `range/down.sh` line 31, important: fix. Confirmed. `is_range_qemu` checks only the program name and the uid, so a reused pid of another qemu-kvm of the same user passes. Fix: also require `seawall-range-<name>` (the `-name` argument of line 269) in the cmdline.
4.  `range/up.sh` line 345, important: fix. Confirmed. The README (line 53) offers `SEAWALL_RANGE_MACHINES` for a test with a changed copy, but the run's scope file comes from the fixed `range/scope.toml`. Fix: check before any machine starts that `scope.toml` lists the same names and ports as the machines file, or build the scope file from the machines file.
5.  `range/up.sh` line 296, nit: follow-up. Confirmed. The deadline is checked once per pass, so a pass of slow ssh calls can overrun `SEAWALL_RANGE_TIMEOUT`. The fix changes the wait loop and is not trivial, so it goes to `followups.md`.
6.  `range/up.sh` line 46, nit: fix. Confirmed. `timeout(1)` with a duration of 0 runs with no limit. Rejecting a zero lifetime is one more case pattern, a trivial fix.
7.  `range/up.sh` line 114, nit: fix. Confirmed, and already item 4 of `followups.md`. Adding `[ "$port" -le 65535 ]` is trivial.
8.  `range/up.sh` line 193, nit: fix. Confirmed. One `read(2)` of `dd bs=24 count=1` on a pipe can return fewer than 24 bytes. Replacing `dd` with `head -c 24` is trivial.
9.  `range/README.md` line 55, nit: fix. Confirmed, and already item 3 of `followups.md`. The README says "about 80 seconds" and the checklist says 47 to 78 seconds. Giving the measured range is trivial.

Marked to fix: 8 (findings 1, 2, 3, 4, 6, 7, 8 and 9). Contested: none. Follow-up: finding 5.

Blocking issues: none
