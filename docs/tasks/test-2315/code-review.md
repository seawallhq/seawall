# Code review of TEST-2315

Note: the `code-review` skill (`code-review medium 7`) ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #7 and its head by the agent that runs the code review. The instructions forbid subagents for the finder angles, so all four angles ran in that one agent. The output held no local absolute paths, so no path was replaced and no backticks were added.

Reviewed head: 2a91213ad7e65aab414795e3b161d5595c8948e6

```json
[
  {
    "file": ".github/workflows/ci.yml",
    "line": 58,
    "summary": "The Rust link can fail with missing C runtime files on an image that has a compiler but not libc6-dev. The apt step installs build-essential only when `command -v cc` fails, yet its own comment says cc and libc6-dev link the Rust build, and Debian's gcc only recommends libc6-dev. Fix: also check `dpkg -s libc6-dev` and add libc6-dev (or build-essential) to the packages when it is missing.",
    "failure_scenario": "The seawall image is rebuilt with gcc installed through `apt-get install --no-install-recommends gcc`. `command -v cc` succeeds, so nothing is installed. `cargo clippy` links the serde build scripts and fails with \"cannot find crt1.o\" or \"cannot find -lc\", so the job ends with `check.sh: FAIL clippy`.",
    "severity": "nit"
  },
  {
    "file": ".github/workflows/ci.yml",
    "line": 14,
    "summary": "The workflow runs code from any pull request on the owner's homelab runner, including a pull request from a fork, with no same-repository guard. The `pull_request` trigger with `runs-on: seawall` has no `if:` on the job, so the only protection is the repository setting that controls fork workflows. Fix: add `if: github.event.pull_request.head.repo.full_name == github.repository` to the `check` job, or record that the fork-workflow setting must stay off.",
    "failure_scenario": "A user with read access forks the private repository while \"Run workflows from fork pull requests\" is enabled, and opens a pull request that changes scripts/check.sh to run a payload. The job runs that script on the seawall runner inside the owner's homelab network.",
    "severity": "nit",
    "category": "security"
  }
]
```

## Triage

### Finding 1: .github/workflows/ci.yml:58, cc present without libc6-dev (nit): fix

Decision: fix. The finding is a nit, and the fix is trivial, so it is marked to fix and not in `followups.md`.

Evidence: the finding holds against the code at this head.

* `ci.yml` line 53 says "cc and libc6-dev link the Rust build", but line 58 only checks `command -v cc`. Nothing checks for libc6-dev.
* On Debian and Ubuntu, `gcc` lists `libc6-dev` under Recommends, not Depends. An image that installs gcc with `--no-install-recommends` has `cc` and no `crt1.o` or `libc.so`. The link of the serde build scripts under `cargo clippy` then fails.
* The `[⏳ ACK]` blind-spot line on the runner image says the current image has no `cc`, so the first run takes the build-essential path. The gap opens only when the image changes.

Fix to make: add `dpkg -s libc6-dev >/dev/null 2>&1 || packages+=(libc6-dev)` next to the cc check. The change is in `ci.yml`, so it needs the fix-diff round of rule 16.

### Finding 2: .github/workflows/ci.yml:14, no fork guard on the self-hosted job (nit, security): fix

Decision: fix. The finding is a nit, and the fix is one line, so it is marked to fix and not in `followups.md`.

Evidence: the finding holds against the code at this head.

* The job has `runs-on: seawall` (line 29), the trigger is `pull_request` (line 14), and no `if:` limits the job to branches of this repository.
* The checklist's "Pre-review exclusions" leave out the fork guard because the repository is private. A private repository can still allow forks and fork workflows in its settings. The workflow then has nothing of its own that keeps fork code off the homelab runner.
* The exclusion stands as a judgment, not a defect, so the severity stays nit. The guard is cheap defense in depth and does not change how a pull request from this repository runs.

Fix to make: add `if: github.event.pull_request.head.repo.full_name == github.repository` to the `check` job, with a comment that gives the reason. The change is in `ci.yml`, so it needs the fix-diff round of rule 16.

Blocking issues: none
