# Checklist: M2-G the M2 range test and its pass condition

Macro task: 01a28a4e-25b9-7315-a573-c53f448b5356
Task id: test-2350
Branch: task/test-2350
Review baseline: 86cfa6cb1caaee50e31832b1962dce039a2f2140
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Milestones" (M2), "Test range", "Verification Plan", "The helper" (exit codes, guard timer, `pending`), "Closed lists" (step types, health types), "Check files", "Processes on the tool's machine" (`fix_plan`, `fix_approve`, `fix_reverse`), "Record", "2. `helper/` (M0)" (the refused-input list), "9. `range/` (M0)" and "10. `docs/`"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", "The integration check", rule 3 (Records), rule 8 (Merging: the gate files and `## Gate changes`), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2-F TEST-2349 is on `main` at 86cfa6c), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: the pin of `actions/upload-artifact`), "Lessons from earlier repositories" (tests stay away from real servers, real system files and the user's SSH keys)

## Goal

Script the M2 pass condition of the design as `range/test-m2.sh`, run it on the owner's range and in the `integration` job on a GitHub-hosted runner, and publish the record of the CI run, checked with `scripts/verify_chain.py`, in `docs/runs/m2/`. The pass condition: for each of the three reversible check files, the fix closes the finding, the reverse restores the fact to its prior value, and a failed health check triggers the reverse. For the two reachability-affecting steps, the target reverses the step by itself when the tool is disconnected. The helper refuses each case of the refused-input list.

## Dependency

M2-F (TEST-2349, `retest`, its timer and `uninstall`, commit 86cfa6c) is on `main`, and so are M2-A to M2-E. The branch starts at 86cfa6c, the review baseline. No code of an unmerged task is needed.

## Decisions

*   **No shipped code changes.** The test drives the gateway, the executor and the command line of the tree as they are. The failure cases use changed scratch copies of the tree, as `range/test-m1.sh` does.
*   **`tcp_connect` on the range.** `tcp_connect` connects to the target's `host` on the port of the finding (8080), and the range forwards only port 22 today, so the fix of `management-port-public.toml` always fails its health check. Each planted machine gets a loopback address of its own on the range host: `debian-planted` `127.0.0.2` and `ubuntu-planted` `127.0.0.3`, a new key `address` in `range/machines.toml`. `range/up.sh` adds the forwards `<address>:<ssh_port>` to port 22 and `<address>:8080` to port 8080 for a machine with the key, next to the forward on `127.0.0.1`, which stays. `range/scope.toml` and `range/test-m1.sh` do not change. `range/test-m2.sh` writes the address of each planted target into its scratch copy of the scope file. The guest sees a connection through QEMU's user-mode network from `10.0.2.2`, inside `10.0.0.0/8` of the shipped allowed list, so `tcp_connect` passes after the firewall step.
*   **A failed health check.** A changed gateway build `gateway-ssh-health`, with `SSH_RECONNECT_TIMEOUT` in [crates/gateway/src/health.rs](../../../crates/gateway/src/health.rs) set to 1 millisecond in the scratch copy, fails `ssh_reconnect` with `timeout` for `ssh-password-login` and `default-account-unlocked`. A changed gateway build `gateway-port-health`, whose scratch `management-port-public.toml` has `allowed = "192.0.2.0/24"`, fails `tcp_connect` for real: the firewall step shuts out `10.0.2.2`. Each changed build must differ from the gateway of the tree, as in `test-m1.sh`.
*   **Disconnected tool.** The test calls the helper itself over SSH as `seawall-write` with the run's `write_key` and `known_hosts`: `apply ssh_disable_password_login <plan id> 30` and `apply firewall_restrict_port 8080 10.0.0.0/8 <plan id> 30`, with plan ids of its own, and sends no `confirm`. It then reads `pending` every 5 seconds for up to 120 seconds, until it no longer lists either plan id, and reads each fact back. This is what the target does when the tool is gone, and the record holds no line of it.
*   **The refused-input list on the range.** `helper/tests/refused_input.sh --list` prints each refused case as one line of `printf %q` words and runs nothing. `range/test-m2.sh` sends each case through the forced command of the key file, as `seawall-read` when its first word is `inspect` and as `seawall-write` otherwise, to `debian-clean` and `ubuntu-clean`. The forced command splits `$SSH_ORIGINAL_COMMAND` on blanks, so a case with an empty word or a blank inside a word reaches the helper as another input, and some of those are valid commands (a guard delay of `''` gives `apply ssh_disable_password_login p1`, and a port of `' 22'` gives a firewall step on port 22). The test never sends such a case: it counts it as not sendable, and `scripts/check.sh` step 10 covers it with the exact words. A sent case passes with exit 64, no stdout and one stderr line when its first word is `inspect`, `apply`, `confirm` or `reverse`. Any other first word matches no sudo rule, so it passes with sudo's refusal, exit 1 and no stdout, as "What the tool places on a target" says. After the cases, `pending` reads `none` on both machines. The test prints the sent and the not-sent counts and fails when it sent none.
*   **The published record.** The gateway writes the caller's user name into every line, and on the owner's range host that is the range user, which must stay out of the repository. So the published record is the one of the CI run, whose caller is the runner's user. `range/test-m2.sh <run folder> [<export folder>]` copies the export that `scripts/verify_chain.py` accepted to the export folder. `scripts/check-integration.sh` passes `<dir>/m2-record`, and `.github/workflows/integration.yml` uploads it as the artifact `m2-record` after a `PASS range`. The builder downloads it with `gh run download`, runs `scripts/verify_chain.py` on it again, checks that it holds none of the three values of the range settings file, and commits it to `docs/runs/m2/` with a README.
*   **Gate files.** The change touches two gate files, `scripts/check-integration.sh` and `.github/workflows/integration.yml`, so the pull request needs the owner's `Accepted by: owner` line under `## Gate changes` before `scripts/merge.sh` merges it.

## Change targets

- [ ] range/test-m2.sh (create): the M2 range test. Usage `range/test-m2.sh <run folder> [<export folder>]`. It needs `scope.toml`, `read_key`, `write_key` and `known_hosts` in the run folder and never writes there. It builds the gateway, the executor and the command line of the tree, and `gateway-ssh-health` and `gateway-port-health` from scratch copies, into one `CARGO_TARGET_DIR`. It starts each gateway with `--config` of a scratch `config.toml` with `guard_delay_seconds = 30`, `--executor-socket` and both roles on the primary group of the user, and one executor with `--write-key`, `--scope` and `--gateway-user` of that user. All gateways write to one record. The cases, each with one `ok <case>` line, on `debian-planted` and `ubuntu-planted`:
    *   `build`: the five builds, and the two changed gateways differ from the gateway of the tree.
    *   `check`: `seawall check` gives a finding for each of the three reversible files on both planted targets.
    *   `fix-closes`: for each reversible file and planted target, the fact read over SSH as `seawall-read`, then `fix plan <target> <check> [<argument>]` (`guest` for `default-account-unlocked`, `8080` for `management-port-public`), `fix approve` with state `applied`, and `seawall check --target` gives `clean` for that file.
    *   `reverse`: `fix reverse` of each of those plans gives `reversed`, the fact equals the value read before the plan, and `pending` does not list the plan id.
    *   `health-fails`: with `gateway-ssh-health` for the two SSH files and `gateway-port-health` for `management-port-public`, on each planted target, `fix plan` and `fix approve` end `reversed`, the health line has `passed` false with reason `timeout` or `connect_failed`, the fact equals its prior value, and `pending` does not list the plan id.
    *   `guard-reverse`: the two reachability-affecting steps applied directly with a guard delay of 30 seconds and no `confirm`, on each planted target, as in the decision above: each fact changed after the apply, and within 120 seconds `pending` lists neither plan id and each fact equals its prior value.
    *   `refused-input`: the cases of `refused_input.sh --list` on `debian-clean` and `ubuntu-clean`, as in the decision above.
    *   `verify-chain`: `seawall evidence export`, `scripts/verify_chain.py` on the copy, and the copy to the export folder when one is given.
    The output and exit codes are those of `test-m1.sh`: `FAIL <case>: <what differed>` at the first failure, last line `test-m2: PASS` (exit 0) or `test-m2: FAIL <case>` (exit 1), usage error exit 2. On exit it stops the gateway and the executor.
- [ ] [range/machines.toml](../../../range/machines.toml) and [range/up.sh](../../../range/up.sh) (modify): the key `address` on the two planted machines and its two forwards, as in the decision above. `up.sh` checks the form `127.0.0.<n>` with n from 2 to 254, refuses an address that appears twice, and refuses to start when a listener holds port 8080 or the SSH port on that address or on a wildcard address.
- [ ] [helper/tests/refused_input.sh](../../../helper/tests/refused_input.sh) (modify): `--list`, as in the decision above. Without it, the test runs as before.
- [ ] [scripts/check-integration.sh](../../../scripts/check-integration.sh) (modify, gate file): step 2 runs `range/test-m2.sh <dir>/run <dir>/m2-record` after `test-m1.sh`, with `FAIL test-m2`, removes `<dir>/m2-record` before `up.sh`, and its comment.
- [ ] [.github/workflows/integration.yml](../../../.github/workflows/integration.yml) (modify, gate file): a step that uploads `<dir>/m2-record` as the artifact `m2-record` when the check passed, with `if-no-files-found: ignore` for a light run and `retention-days: 30`, through `actions/upload-artifact` pinned by the commit sha of its newest release (rule 20), and the header comment. The timeout of 60 minutes stays: the integration runs of today take about 4 minutes.
- [ ] [scripts/tests/test_check_integration.sh](../../../scripts/tests/test_check_integration.sh) (modify): a `test-m2` stub, the call `test-m2 <dir>/run <dir>/m2-record` in the order of calls, and a failing `test-m2` that still calls `down.sh` and ends `FAIL test-m2`.
- [ ] [range/README.md](../../../range/README.md) (modify): the second forwards in the table and in "Reach the machines", the file `test-m2.sh`, and a section "The M2 range test" with its cases, what it needs from the run folder, the export folder, and that it changes the planted machines and reverses each change.
- [ ] [helper/README.md](../../../helper/README.md) (modify): `--list`.
- [ ] [AGENTS.md](../../../AGENTS.md) (modify): "The integration check", step 2: `test-m2.sh` and the artifact `m2-record`.
- [ ] [docs/designs/seawall.md](../../designs/seawall.md) (modify): "Test range" (the loopback address and the 8080 forward of each planted machine, and why), "Milestones" (M2: the record is in `docs/runs/m2/`), "9. `range/` (M0)" (`test-m2.sh` and the `address` key) and "10. `docs/`" (`docs/runs/m2/`).
- [ ] docs/runs/m2/ (create): the record files of the CI run (`evidence-NNNNNN.jsonl`), and README.md with the commit and the run of the `integration` workflow that wrote them, the last fingerprint, and the command that checks them with `scripts/verify_chain.py`. Before the commit: `scripts/verify_chain.py docs/runs/m2` exits 0, and a search for each of the three values of the range settings file finds nothing, without writing those values anywhere.
- [ ] Runs (this checklist, "## Range runs"): one passing run of `range/up.sh`, `range/test-m1.sh`, `range/test-m2.sh` and `range/down.sh` on the owner's range, from a copy of the tree on `<range host>` in `<range dir>`, with the date, the commit and the `test-m2: PASS` line. One passing `integration` run in CI with its run id, its commit and `check-integration.sh: PASS range`.
- [ ] Writing audit (rule 18) of range/README.md, helper/README.md and docs/runs/m2/README.md: better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full on each changed document, with the fixes of each skill in before the next runs. Findings, or "no finding", for each document and skill under "## Writing audit".
- [ ] Checks: `shellcheck` on the changed shell files, `bash helper/tests/refused_input.sh`, `scripts/tests/test_check_integration.sh`, `scripts/check_docs.py`, then `scripts/check.sh` before the diff review.

## Test plan

*   `range/test-m2.sh` on the owner's range after `range/up.sh` and `range/test-m1.sh`, then `range/down.sh`. It is the acceptance test of every pass condition of M2.
*   The `integration` job on the pull request runs it on a GitHub-hosted runner through `scripts/check-integration.sh`, and uploads the record.
*   `scripts/tests/test_check_integration.sh` (step 9 of `scripts/check.sh`) checks the order of the calls and `FAIL test-m2` with stubs.
*   `bash helper/tests/refused_input.sh` still passes without `--list` (step 10), and `--list` prints the same number of cases that a run counts.
*   `scripts/verify_chain.py docs/runs/m2` exits 0.

## Pre-review exclusions

*   No change to the crates, the helper or packaging/: this task tests them.
*   The record of the owner's range run is not published: its lines name the range user. The checklist records the run itself.
*   The CUJ runs of "Verification Plan", "Journeys", and `retest` on the range are not part of the M2 pass condition and are not in this task.
*   `test-m1.sh`, `range/scope.toml` and the forwards on `127.0.0.1` do not change, so a tunnel from another machine works as before for M1. `test-m2.sh` runs on the range host or the CI runner only.
*   No new Rust dependency. The one new external pin is `actions/upload-artifact`.

## Known blind spots

*   [⚠️ UNVERIFIED] QEMU's user-mode network binds a host forward to `127.0.0.2` and `127.0.0.3` on the range host and on the runner with no setup, and the guest sees the connection from `10.0.2.2`. The first range run settles both.
*   [⚠️ UNVERIFIED] `ssh_reconnect` with a limit of 1 millisecond always ends in `timeout` against a range machine. The first range run settles it.
*   [⚠️ UNVERIFIED] `actions/upload-artifact` uploads with the read-only token of the job, and the newest release on the day of the change. The builder checks the release page, and the first CI run settles the upload.
*   [⏳ ACK] The fact of `account_state guest` after a `reverse` is `unlocked` again, with the prior expiry restored. The helper's own tests do not run on a real target, so the `reverse` case on both distributions is its first check there.
*   [⏳ ACK] gitleaks can match a 64-digit fingerprint of the published record. When it does, `.gitleaks.toml` gets an allowlist by the path `docs/runs/m2/` and the rule, never by commit.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

## Gate changes

The pull request changes these gate files. The owner's acceptance line goes here.

*   `scripts/check-integration.sh`
*   `.github/workflows/integration.yml`

> **BLUF:** The change adds a range test that drives the fix flow, several processes and two gate files, and it rests on unverified behaviour of QEMU and a CI action, so a spec review comes before the build.

---

Spec review: required

## Handoff

*   Step done: checklist.
*   Head: the commit that adds this checklist, on 86cfa6c.
*   Next step: spec review round 1.
*   Files to read: docs/tasks/test-2350/egm_lite_checklist.md.
