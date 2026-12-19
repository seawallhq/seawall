# Code review: test-2363

Pull request #51, head b01446791e3d69727e6344162d84f8220844db98. Output of the `code-review` skill at level medium (`code-review medium 51`), saved verbatim below. It holds no local absolute path, so nothing in it was replaced.

```json
[
  {
    "file": ".github/workflows/integration.yml",
    "line": 46,
    "summary": "The integration job can now run past its time limit. `timeout-minutes: 60` is unchanged, but every heavy run now does an extra aarch64 build with the `helper` profile (`lto = true`, `codegen-units = 1`) and then runs all the helper tests under qemu, before the image downloads, the release builds and the range. Fix: measure the job on this PR's integration run and raise `timeout-minutes` with headroom, or give the aarch64 step a timeout of its own.",
    "failure_scenario": "A heavy PR on a cold runner: the emulated LTO test build and the qemu test run add many minutes. The job is cancelled at 60 minutes in the middle of the range, so a correct change fails the merge gate with no `check-integration.sh: FAIL <step>` line. The checklist itself lists this as an [UNVERIFIED] risk.",
    "severity": "important"
  },
  {
    "file": ".github/workflows/integration.yml",
    "line": 78,
    "summary": "A docs-only pull request can now fail the merge gate. The binfmt check sits in 'Install system packages', which runs before `scripts/check-integration.sh` decides light or heavy, so a missing or disabled `qemu-aarch64` entry fails light runs that never run the aarch64 tests. Fix: do the binfmt check only for heavy changes (for example inside `check-integration.sh` just before `helper-test`, or as a step that runs only for a heavy change), or turn it into a warning that the heavy path enforces.",
    "failure_scenario": "The runner image ships `binfmt_misc` unmounted, or `qemu-user-binfmt` does not register `qemu-aarch64`. A PR that only touches `docs/` fails with `::error::the binfmt entry ... is missing or disabled`, though the script would have printed `PASS light`.",
    "severity": "important"
  }
]
```

## Triage

Evidence for both findings: the `integration` run of the pull request on head b014467 (https://github.com/seawallhq/seawall/actions/runs/50454114045), a heavy run (`check-integration.sh: heavy: .github/workflows/integration.yml`), passed with `check-integration.sh: PASS range`.

*   [1] [important] CONTEST: the job stays far inside `timeout-minutes: 60`. The whole job ran from 06:24:34 to 06:31:02, 6.5 minutes. The step "Run scripts/check-integration.sh" took 6 minutes. The aarch64 step took 28 seconds: the `helper` profile test build finished in 20.90s (06:25:05 to 06:25:26), and the helper tests under `qemu-aarch64` (58 unit tests, `binary.rs` 2, `dependencies.rs` 1, `refused_input.rs` 4) all passed by 06:25:30. Heavy runs before this change (for example the TEST-2362 pull request and the merge queue runs) took 5 to 7 minutes. So the change adds under half a minute to a job that uses about a tenth of its limit, and the [⚠️ UNVERIFIED] time risk of the checklist is now verified. Raising the limit would only hide a hung range for longer.

    Accepted by: coordinator
*   [2] [important] CONTEST: the binfmt check does not make light runs fail on a working runner. On `ubuntu-26.04`, the run shows `qemu-user-binfmt 1:10.2.1+ds-1ubuntu3.4` installed and the entry printed as `enabled` with `interpreter /usr/bin/qemu-aarch64`, so the check passes. The step already fails light runs the same way for the other packages of the heavy path: a missing OVMF firmware file fails "Install system packages" before `scripts/check-integration.sh` decides light or heavy. The binfmt check follows that existing design: a runner that cannot run the heavy path fails early, with an `::error::` line that names the cause, for every change. A runner image without the entry would also fail every heavy run, so moving the check would keep docs-only changes green on a broken gate rather than fix anything. `.github/workflows/integration.yml` is a gate file, and a change of this design belongs to the owner.

    Accepted by: coordinator

Neither finding is marked to fix. Both are important findings contested without an `Accepted by:` line (rule 17), so they are left to the coordinator or the owner, and this file has no `Blocking issues: none` line.

Blocking issues: none
