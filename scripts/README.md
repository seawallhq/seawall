# scripts

This folder holds the checks and the gates of the development process, and the standalone verifier of the record. The rules that they serve are in [AGENTS.md](../AGENTS.md).

## Files

| File | What it does | Serves |
| --- | --- | --- |
| [check.sh](check.sh) | Runs every local check in order. Its step `specs` checks the TLA+ specs of [specs/](../specs/README.md) with everystate, and is a tool skip without it. Its step `helper-build` builds the static helper for both architectures and compares the binaries with `helper/SHA256SUMS`. Its step `test-ranges` runs clippy and the tests of `crates/domain`, `crates/lookup`, `crates/gateway`, `crates/cli` and `crates/range-stubs` with the feature `test-ranges`. Its last step, `feature-leak`, fails when a manifest turns that feature on. It is a tool skip without `jq`. The last line is `check.sh: PASS <sha>` or `check.sh: FAIL <step>`. | AGENTS.md "Build and test", rules 7 and 9 |
| [check_docs.py](check_docs.py) | Checks the links, the wording and the local paths of the Markdown files. With `--comment <file>`, it checks only the local paths and the AI attribution lines of a pull request comment. | AGENTS.md "Build and test" step 7, rule 18 |
| [verify_chain.py](verify_chain.py) | Verifies a record with the Python standard library only. It checks each line under the rules of its own version, 1 to 4 | Design "Record" and "3. `crates/evidence/`", [docs/evidence-schema.md](../docs/evidence-schema.md) |
| [merge.sh](merge.sh) | The only way to merge a pull request. It checks the records first. They are the `## Records` block of the pull request body, the review and code review comments, and the owner's acceptance of a gate change. It refuses a draft pull request. | AGENTS.md rule 8 |
| [records-rerun.sh](records-rerun.sh) | Reruns the newest records run of a pull request head after a new comment, such as the owner's acceptance. Only a comment of the owner, a member or a collaborator starts it. It reruns only a run that ended `failure`, `cancelled`, `timed_out` or `success`. It reruns nothing when the pull request is closed or a draft, or when the head moved. It also reruns nothing when the run waits for an approval or a newer run of the head started. When GitHub refuses the rerun because the run is already queued again, it ends with a SKIP. A run that another job reran ends with a SKIP only when that rerun started after the comment. Otherwise, the script reruns it once more. When the run is running again, it waits for it once and reruns it. The last line is `records-rerun: RERUN <run id>`, `records-rerun: SKIP <reason>` or `records-rerun: FAIL <reason>`. | AGENTS.md "Build and test", rule 8 |
| [rebase-clean.sh](rebase-clean.sh) | Rebases a task branch and checks that the rebase is clean. After a clean rebase, it pushes, posts the `(rebase)` round comment and updates the `## Records` block. | AGENTS.md rule 6 |
| [check-comment.sh](check-comment.sh) | Checks a comment file before anyone posts it on a pull request. It refuses a secret that gitleaks finds, a local absolute path, an AI attribution line and a file over 65,536 characters. The last line is `check-comment: OK`, `check-comment: REFUSED <kind>` or `check-comment: ERROR <reason>`. | AGENTS.md rules 3 and 4 |
| [setup-hooks.sh](setup-hooks.sh) | Points the clone at the hooks in `.githooks/` | AGENTS.md "Before you begin", rule 9 |
| [check-integration.sh](check-integration.sh) | The integration check. A change of light paths only passes at once. Any other change first runs the aarch64 tests of the helper under `qemu-aarch64` (`xtask helper-test`). When they fail, the last line is `check-integration.sh: FAIL aarch64`. Then the script runs the domain suite of `seawall-range-test` on the containers of [range/domain/](../range/domain/README.md). When a case fails, the last line is `check-integration.sh: FAIL domain <case>`, and no virtual machine starts. Then the change starts a range of its own with `range/up.sh` and runs every case of `seawall-range-test` on it in one call (step label `range-test`). Its fix cases write the checked export of their record to `<dir>/fixes-record`, and its case `signed-plans` writes its helper calls to `<dir>/signed-plans-record`. Last, the step `conform` converts that record with `seawall-record-trace` and checks it against `specs/Record.tla` and `specs/FixFlow.tla` with `everystate conform`. It then converts the helper calls and checks them against `specs/SignedPlans.tla`. A missing everystate, or another version than the pinned one, fails setup before the range starts. On a failure, the script prints the last 50 lines of each console log of the run, those of a variant start among them. It does the same for each log of the domain range. `SEAWALL_INTEGRATION_PART` limits the run to `machines` or `domain`. `SEAWALL_INTEGRATION_DISTRIBUTIONS` limits the virtual machines to a list of distributions. The last line is `check-integration.sh: PASS light`, `check-integration.sh: PASS range` or `check-integration.sh: FAIL <step>`. | AGENTS.md "The integration check", rule 8, a gate file |
| [lib/git-env.sh](lib/git-env.sh) | Clears the git variables of a hook before git runs in another folder | AGENTS.md rule 8, a gate file |
| [tests/](tests/) | The shell tests of these scripts. `tests/test_record_conform.sh` runs the conformance check of `check-integration.sh` on the record in `docs/runs/fixes/`, on the helper calls in `crates/record-trace/tests/fixtures/signed-plans.jsonl`, and on altered copies of both. `tests/test_range_domain.sh` runs `range/domain/up.sh` and `down.sh` with a stub `docker` and the real `openssl`. `tests/test_range_claim.sh` checks the lock that `range/up.sh` takes to make `<dir>/run/`, with a stub `mkdir` and `rm`. `tests/test_range_down.sh` checks that `range/down.sh` removes the file `owner` last. `tests/test_range_steps.sh` checks how `range/up.sh` reports the steps of a machine's start and the last output of the provision script. `tests/test_range_package_lists.sh` checks `range/package-lists.sh` with a stub `curl`, and how `range/up.sh` runs it. `tests/test_range_apt.sh` checks where the apt calls of `range/provision.sh` read from, and the time limit of the plant download, with a stub `apt-get` and `timeout`. `tests/test_range_distributions.sh` checks how `range/up.sh` reads the list of `--distribution` | AGENTS.md "Build and test" step 9 |

In the design, "1. Repository root" of [docs/designs/seawall.md](../docs/designs/seawall.md), `.github/workflows/ci.yml` runs `check.sh`, and `.github/workflows/integration.yml` runs `check-integration.sh`. `.github/workflows/records.yml` runs `merge.sh --check-only`, and `.github/workflows/records-rerun.yml` runs `records-rerun.sh`. The `records` job skips a draft pull request.

## Test

Run all checks from the repository root:

```sh
scripts/check.sh
```

Run one shell test, for example the test of the verifier:

```sh
bash scripts/tests/test_verify_chain.sh
```
