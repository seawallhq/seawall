# Code review: TEST-2335

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again by hand at level medium on pull request #25 at head `e77b563fff084de31d48b72fa0e82aca3dc9fafb`. The instructions run their finder angles in one context and call for no subagents, so one agent ran all of them. The output holds no local absolute path, so no path was replaced and no backticks were added for one (AGENTS.md rule 4).

## Output

```json
[
  {
    "file": "helper/seawall-helper",
    "line": 1422,
    "summary": "The scheduled reverse can kill itself before it restores anything, so the guard silently fails and the step stays applied. In `reverse`, every run with `timer_run` not 1 now calls `stop_unit \"seawall-reverse-$plan_id.service\"` before `restore`, and `timer_run` is 1 only when `/proc/self/cgroup` is exactly the single line `0::/system.slice/seawall-reverse-<plan id>.service`; any other content (a hybrid or legacy cgroup host, which lists one line per hierarchy) counts as a manual run, including the timer's own run. Fix: fail safe on the timer's own run, for example skip the service stop when `systemctl show -p MainPID --value seawall-reverse-$plan_id.service` equals `$$` (the helper is the service's main process), instead of relying only on an exact cgroup match.",
    "failure_scenario": "A target booted with the hybrid cgroup hierarchy (systemd.unified_cgroup_hierarchy=0, still accepted by systemd 255 on Ubuntu 24.04 and 257 on Debian 13) runs `apply ssh_disable_password_login p1 60` and the tool loses its connection, so nobody confirms. After 60 seconds the timer runs `seawall-helper reverse p1`; /proc/self/cgroup has several lines, so timer_run=0; the reverse stops the timer, then runs `systemctl stop seawall-reverse-p1.service`, which sends SIGTERM to its own control group and kills the helper before `restore`. Password login stays disabled, no `reverse-failed` marker is written, and the journal shows only the stop. Before this change `reverse` never stopped its own service, so the restore ran.",
    "severity": "important"
  }
]
```

## Triage

*   [1] [important] helper/seawall-helper:1422. Fix. Confirmed: `write_mode_plan` sets `timer_run=1` only on the exact one-line match of `/proc/self/cgroup` (helper/seawall-helper, lines 1358-1362), and the checklist says any other content "counts as a manual run". `reverse` then calls `stop_unit "seawall-reverse-$plan_id.service"` whenever `timer_run` is not 1 (lines 1421-1423), before `restore` (line 1425). `stop_unit` runs `systemctl stop` (line 1035), which ends every process of the service, the calling helper included, so the restore never runs and `fail_reverse` never writes the marker. The change made the stop of the service new in `reverse`; before it, `reverse` stopped only the timer ("Its own service is never stopped"). The design names cgroup v2-only targets, but the helper still gives up the guard on a host that it does not recognize, where it should fall back to the old, safe behavior. The fix keeps the stop of the service for a manual `reverse` and skips it when the service's `MainPID` is the helper's own `$$`, or when the cgroup check is unsure.

## Fixes

*   [1] Fixed in `helper/seawall-helper` and the design's "The helper": see the checklist, "Code-review fixes".

Blocking issues: none
