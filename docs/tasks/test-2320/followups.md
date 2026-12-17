# Follow-ups: TEST-2320

From diff review round 1 (reviewed head `b55643a37a46c0eb093bf402412798b0548de335`):

1.  [P2] `range/down.sh` lines 42-55 and 75-83 remove each pid file right after `TERM` is sent. When a machine survives `KILL`, a second `down.sh` finds no pid file, deletes `<dir>/run/` and reports the range stopped while the process still runs. Remove a pid file only after `wait_gone` succeeds, or keep the pid files of `$stopping` when exiting 1.
2.  [P2] `range/up.sh` lines 268-287 and 173-183: a machine started without a pid file yet (the 10-second pid-file failure path, or a signal before the pid file appears) is invisible to `down.sh` and runs until `SEAWALL_RANGE_LIFETIME`. Save `$!` to `<dir>/run/<name>.launcher.pid` and have `on_exit` or `down.sh` send `TERM` to it when the qemu pid file is missing.
3.  [P3] `range/README.md` line 55 says `up.sh` took "about 80 seconds", while the checklist's range facts say 47 to 78 seconds. Use the measured range in both places.
4.  [P3] `range/up.sh` line 114 accepts an `ssh_port` up to 99999. Also check `[ "$port" -le 65535 ]`.

Items 1 to 4 were fixed by the code-review fixes (`## Code-review fixes` in the checklist).

From the code review (reviewed head `085a3cc9b3cd89d11da94719cb9a12f376962add`):

5.  [nit] `range/up.sh` lines 296-329 check the deadline only after a full pass of the wait loop, and each ssh can take up to 30 seconds, so `up.sh` can wait minutes past `SEAWALL_RANGE_TIMEOUT`. Check the deadline before each ssh, and cap the ssh timeout at the time left.

From diff review round 2 (fix-diff, reviewed head `e44fb2d42398a6397d04852b8b71b4bff406434b`):

6.  [P3] `range/README.md` lines 42 and 53: the refusals of `up.sh` and the `SEAWALL_RANGE_MACHINES` row do not say that a changed machines file must keep the names and ports of `range/scope.toml` (since fix 4, `up.sh` dies on any other copy). The refusals also leave out a zero `SEAWALL_RANGE_LIFETIME` and an `ssh_port` above 65535. Add the scope match to the row and the refusals.

From diff review round 4 (rebase, reviewed head `b45dc8ec6476edf0d83157230ae21590ccf9f258`):

7.  [P3] `range/README.md` lines 71 and 77: the two shell examples hold runs of three spaces, leftovers of removed line continuations. Write each example on one line with single spaces, or use `\` continuations. Fixed with the coordinator decision on round 4: both examples are on one line with single spaces.

From diff review round 5 (decision, reviewed head `e106ab8c5111e4ee1711ed7ff962ee57f7c8a54a`):

8.  [P3] `range/up.sh` lines 23-26 and `range/down.sh` lines 21-24: the `range/local.env` reader takes the value after `SEAWALL_RANGE_DIR=` as it is, so an `export SEAWALL_RANGE_DIR=...` line is not read and a CRLF line end leaves a trailing carriage return in the path. Strip a trailing `\r` in the `sed` expression, or say in "Local settings" that the file uses Unix line ends.
9.  [P3] `range/README.md` line 24 ("RHEL and its rebuilds") and the round 1 reviewer output of `spec-review.md` name the range node's OS family, though not its release. Write "some distributions" if the owner wants no hint of the family.
