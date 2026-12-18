# Code review: TEST-2324

Note: the `code-review` skill ran forked and returned no text to the runner. The output below comes from its instructions, run again at level medium on pull request #19 at head `83c21db979045035eb360632afa94cc91ee82d79`. The instructions call for finder angles run in one context; they were followed in this one agent, with no subagents. The output has no local absolute paths, so no path was replaced.

## Output

```json
[
  {
    "file": "scripts/tests/test_packaging.sh",
    "line": 17,
    "summary": "On a machine whose first `python3` is older than 3.11, `scripts/check.sh` fails at the shell tests with `test_packaging: FAIL config.toml: ... No module named 'tomllib'`. The new test imports `tomllib`, which arrived in Python 3.11, and nothing in the test or in AGENTS.md asks for that version. The stock macOS `/usr/bin/python3` is 3.9.6, and Ubuntu 22.04 ships 3.10. Fix: check `sys.version_info >= (3, 11)` and print a clear message, or read the four flat `key = value` lines without `tomllib`. Also state the minimum Python version in AGENTS.md \"Before you begin\".",
    "failure_scenario": "A contributor on macOS whose PATH puts `/usr/bin/python3` (3.9.6) first runs `scripts/check.sh`, or pushes and the pre-push hook runs it. The heredoc raises ModuleNotFoundError, the test prints FAIL and exits 1, and check.sh ends with `check.sh: FAIL`. The push is then refused even though the packaging files are correct.",
    "severity": "important"
  },
  {
    "file": "packaging/seawall-gatewayd.service",
    "line": 20,
    "summary": "When `/etc/seawall/installation` exists but is empty, or has no final line feed, the gateway never starts and systemd restarts it forever. `AssertPathExists=` passes, then `read -r id` or `[ -n \"$$id\" ]` exits 1. `Restart=on-failure` with `RestartSec=5s` gives about 2 starts in 10 s, below the default `StartLimitBurst=5` in 10 s, so the start limit never stops the loop. The no-line-feed case is already in followups.md, but the endless restart is not. Fix: add `StartLimitIntervalSec=`/`StartLimitBurst=` so the unit gives up, or `RestartPreventExitStatus=` for the shell's exit code, and accept a last line with no line feed.",
    "failure_scenario": "An operator writes the identifier by hand with `printf %s <uuid> > /etc/seawall/installation`, or a crash leaves an empty file. `systemctl enable --now seawall-gatewayd` loops every 5 s and fills the journal, and the docs promise that `systemctl status` names the problem, which it does not.",
    "severity": "nit"
  },
  {
    "file": "packaging/seawall-executord.service",
    "line": 14,
    "summary": "With this unit's `UMask=0077`, an executor that binds its socket the usual way makes `/run/seawall-executor/executor.sock` mode 0700, owned by `seawall-exec`. The gateway, running as `seawall-gw`, then cannot connect, because a Unix socket needs write permission. The design moves the peer check into the executor \"as for the gateway\", but the gateway's socket works only because the gateway chmods it to 0666 itself. Nothing in this unit or in the design tells the M2 executor to do the same. Fix: note in the design (section 8 or 6) that the executor must set its socket mode itself, or add a `--socket-mode`/group approach. The [⏳ ACK] should cover this too.",
    "failure_scenario": "M2 ships `seawall-executord`, which binds with `UnixListener::bind` and no chmod, and the unit is installed as written. The socket is srwx------ seawall-exec, every gateway call to the executor fails with EACCES, and no fix can be applied.",
    "severity": "nit"
  },
  {
    "file": "scripts/tests/test_packaging.sh",
    "line": 45,
    "summary": "The drift test does not pin the read-key path. The `--read-key /var/lib/seawall/keys/gw/read` pattern has no trailing delimiter, unlike the `--record` and `--socket` patterns, so any ExecStart= whose key path starts with that string passes. Fix: add a trailing space or `'` to the pattern, as for the other arguments.",
    "failure_scenario": "Someone changes the gateway unit to `--read-key /var/lib/seawall/keys/gw/read.old` or `.../gw/readkey`. The test still prints PASS, and the gateway fails every check because the file `seawall init` writes is `gw/read`.",
    "severity": "nit"
  }
]
```

## Triage

1.  `scripts/tests/test_packaging.sh` line 17, important, `tomllib` needs Python 3.11: fix. Checked: `/usr/bin/python3` on macOS is 3.9.6, and `scripts/check_docs.py` and `scripts/verify_chain.py` both compile and run under 3.9.6, so this test is the first part of `scripts/check.sh` that needs 3.11, and AGENTS.md "Before you begin" names only `python3`. Fix: make the test print a clear message when `python3` is older than 3.11, and state the minimum version, Python 3.11, in AGENTS.md "Before you begin".
2.  `packaging/seawall-gatewayd.service` line 20, nit, endless restart on an empty or unterminated installation file: follow-up. Checked: `Restart=on-failure` with `RestartSec=5s` starts at most 3 times in the default 10 s `StartLimitIntervalSec=`, below the default `StartLimitBurst=5`, so the start limit never stops the loop. Only `seawall init` writes the file in M0, and it writes a final line feed. Added to followups.md next to the existing line-feed follow-up.
3.  `packaging/seawall-executord.service` line 14, nit, the M2 executor must set its socket mode itself: follow-up. Checked: the gateway chmods its socket to 0666 in `bind` in `crates/gateway/src/main.rs`, and nothing tells the M2 executor to do the same. The executor does not exist before M2 and the unit is not installed before then. Added to followups.md for the M2 executor task.
4.  `scripts/tests/test_packaging.sh` line 45, nit, the `--read-key` pattern has no trailing delimiter: fix, trivial. Checked: the other patterns end in a space, and `--read-key` is the last argument, so the pattern can end in the closing `'` of the `sh -c` string.

Blocking issues: none
