# Follow-ups: TEST-2324

## From diff review round 1

*   [P3] `scripts/tests/test_packaging.sh`: also check that the executor unit's ExecStart= has `--write-key /var/lib/seawall/keys/exec/write`, the path that `seawall init` writes. The M2 executor task, which changes that unit, can add it.
*   [P3] `packaging/seawall-gatewayd.service` line 20: `read -r id < /etc/seawall/installation` fails when the file has no final line feed. Use `{ read -r id || [ -n "$$id" ]; } < /etc/seawall/installation`, or say in `docs/install.md` that only `seawall init` writes the file.
