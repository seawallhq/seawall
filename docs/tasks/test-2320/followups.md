# Follow-ups: TEST-2320

From diff review round 1 (reviewed head `b55643a37a46c0eb093bf402412798b0548de335`):

1.  [P2] `range/down.sh` lines 42-55 and 75-83 remove each pid file right after `TERM` is sent. When a machine survives `KILL`, a second `down.sh` finds no pid file, deletes `<dir>/run/` and reports the range stopped while the process still runs. Remove a pid file only after `wait_gone` succeeds, or keep the pid files of `$stopping` when exiting 1.
2.  [P2] `range/up.sh` lines 268-287 and 173-183: a machine started without a pid file yet (the 10-second pid-file failure path, or a signal before the pid file appears) is invisible to `down.sh` and runs until `SEAWALL_RANGE_LIFETIME`. Save `$!` to `<dir>/run/<name>.launcher.pid` and have `on_exit` or `down.sh` send `TERM` to it when the qemu pid file is missing.
3.  [P3] `range/README.md` line 55 says `up.sh` took "about 80 seconds", while the checklist's range facts say 47 to 78 seconds. Use the measured range in both places.
4.  [P3] `range/up.sh` line 114 accepts an `ssh_port` up to 99999. Also check `[ "$port" -le 65535 ]`.

Items 1 to 4 were fixed by the code-review fixes (`## Code-review fixes` in the checklist).

From the code review (reviewed head `085a3cc9b3cd89d11da94719cb9a12f376962add`):

5.  [nit] `range/up.sh` lines 296-329 check the deadline only after a full pass of the wait loop, and each ssh can take up to 30 seconds, so `up.sh` can wait minutes past `SEAWALL_RANGE_TIMEOUT`. Check the deadline before each ssh, and cap the ssh timeout at the time left.
