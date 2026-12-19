# scripts

This folder holds the checks and the gates of the development process, and the standalone verifier of the record. The rules that they serve are in [AGENTS.md](../AGENTS.md).

## Files

| File | What it does | Serves |
| --- | --- | --- |
| [check.sh](check.sh) | Runs every local check in order. Its last step, `helper-build`, builds the static helper for both architectures and compares the binaries with `helper/SHA256SUMS`. The last line is `check.sh: PASS <sha>` or `check.sh: FAIL <step>`. | AGENTS.md "Build and test", rules 7 and 9 |
| [check_docs.py](check_docs.py) | Checks the links, the wording and the local paths of the Markdown files. In `spec-review.md` and `diff-review.md`, it also checks the verdict line of each review round. | AGENTS.md "Build and test" step 7, rule 18 |
| [verify_chain.py](verify_chain.py) | Verifies a record with the Python standard library only | Design "Record" and "3. `crates/evidence/`", [docs/evidence-schema.md](../docs/evidence-schema.md) |
| [merge.sh](merge.sh) | The only way to merge a pull request. It checks the records and the check result first. It refuses a draft pull request. | AGENTS.md rule 8 |
| [rebase-clean.sh](rebase-clean.sh) | Rebases a task branch and checks that the rebase is clean | AGENTS.md rule 6 |
| [setup-hooks.sh](setup-hooks.sh) | Points the clone at the hooks in `.githooks/` | AGENTS.md "Before you begin", rule 9 |
| [check-integration.sh](check-integration.sh) | The integration check. A change of light paths only passes at once. Any other change first runs the aarch64 tests of the helper under `qemu-aarch64` (`xtask helper-test`). When they fail, the last line is `check-integration.sh: FAIL aarch64`. Then the change runs the M1 and the M2 range tests on a range of its own, then the case `refused-forced` of `seawall-range-test` (step label `range-test`). The M2 test writes the checked export of its record to `<dir>/m2-record`. The last line is `check-integration.sh: PASS light`, `check-integration.sh: PASS range` or `check-integration.sh: FAIL <step>`. | AGENTS.md "The integration check", rule 8, a gate file |
| [lib/git-env.sh](lib/git-env.sh) | Clears the git variables of a hook before git runs in another folder | AGENTS.md rule 8, a gate file |
| [tests/](tests/) | The shell tests of these scripts, and the stub test of the task runner in `tests/task-runner/` | AGENTS.md "Build and test" steps 8 and 9 |

In the design, "1. Repository root (M0)" of [docs/designs/seawall.md](../docs/designs/seawall.md), `.github/workflows/ci.yml` runs `check.sh`, `.github/workflows/records.yml` runs `merge.sh --check-only`, and `.github/workflows/integration.yml` runs `check-integration.sh`. The `records` job skips a draft pull request.

## Test

Run all checks from the repository root:

```sh
scripts/check.sh
```

Run one shell test, for example the test of the verifier:

```sh
bash scripts/tests/test_verify_chain.sh
```
