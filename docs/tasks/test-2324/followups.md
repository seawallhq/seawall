# Follow-ups: TEST-2324

## From diff review round 1

*   [P3] `scripts/tests/test_packaging.sh`: also check that the executor unit's ExecStart= has `--write-key /var/lib/seawall/keys/exec/write`, the path that `seawall init` writes. The M2 executor task, which changes that unit, can add it.
*   [P3] `packaging/seawall-gatewayd.service` line 20: `read -r id < /etc/seawall/installation` fails when the file has no final line feed. Use `{ read -r id || [ -n "$$id" ]; } < /etc/seawall/installation`, or say in `docs/install.md` that only `seawall init` writes the file.

## From the code review

*   [nit] `packaging/seawall-gatewayd.service`: when `/etc/seawall/installation` is empty or has no final line feed, `ExecStart=` exits 1, and `Restart=on-failure` with `RestartSec=5s` stays below the default start limit, so systemd restarts the gateway forever. Add `StartLimitIntervalSec=` and `StartLimitBurst=`, or `RestartPreventExitStatus=`, so the unit gives up.
*   [nit] `packaging/seawall-executord.service`: with `UMask=0077`, an executor that binds its socket with no chmod makes `executor.sock` 0700, and the gateway as `seawall-gw` cannot connect. The M2 executor task must set the socket mode itself, or give the socket a group that `seawall-gw` is in, and say so in the design.
