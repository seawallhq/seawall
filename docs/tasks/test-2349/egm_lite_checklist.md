# Checklist: M2-F retest, its timer, and uninstall

Macro task: 01a28a4e-2478-73b4-9bd6-741dfd7ad2f0
Task id: test-2349
Branch: task/test-2349
Review baseline: 52712fab4eaf93bc550238860ac9f2707b08fad4
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 5: A weakness returns", "What the tool places on a target", "Processes on the tool's machine" (Roles, Messages, the `check` operation), "Record" (kinds and states), "Re-test", "Non-Functional Requirements" (Uninstall), "Detailed Implementation Plan", "5. `crates/gateway/`", "7. `crates/cli/` (M0 to M2)" and "8. `packaging/` (M0)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2-E TEST-2348 is on `main` at 52712fa), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency), "Lessons from earlier repositories" (tests stay away from real servers, real system files and the user's SSH keys)

## Goal

Add the gateway operation `retest`, which re-runs the check files behind closed findings, by check id and target. Add the command `seawall retest` that sends it, and the systemd service and timer in packaging/ that run it. Add `seawall uninstall`, which removes the tool's own files from the tool's machine, says what it removed, and prints the commands that remove each item of "What the tool places on a target". A second run removes nothing.

## Dependency

M2-E (TEST-2348, the command line fix commands, `stop` and `resume`, commit 52712fa) is on `main`, and so are M2-D (TEST-2347) and M2-C (TEST-2346). The branch starts at 52712fa, the review baseline. No code of an unmerged task is needed.

## Decisions

*   **A closed finding.** A pair of target and check id is closed when the record holds a check line of the pair with state `finding` and, after it, either a check line of the pair with state `clean` or an `outcome` line, action `apply`, state `applied`, whose `corr` is the plan id in `outputs.plan.plan_id` of a check line of the pair. A check line of a pair is kind `check`, component `gateway`, action `check`, `fix_plan` or `retest`, a string `target` and a string `outputs.check`. Once a pair is closed, every later `retest` runs it. So a weakness that returns is reported at each run, until it is closed again or the target leaves the scope file. A plan reversed after its apply leaves the pair in the set, and the next run reports the finding again.
*   **The gateway operation `retest`.** `{"op":"retest"}`, with no field, by an operator or an approver (the Roles of the design allow both already). It is not refused while the gateway is stopped, as `check` is not.
    *   The gateway reads its record folder with `evidence::read_chain` while it holds the writer lock, so no append runs in the middle of the read. The pure function that finds the closed pairs from the lines is in a new module `crates/gateway/src/retest.rs`. A record that cannot be read gives one `refusal` line with `record_unreadable` and the error in `detail`.
    *   It loads the scope file as `check` does (`scope_file_invalid`). It runs the targets of the closed pairs in scope-file order: the gate as in `check`, then only the check files of the closed pairs of that target, in file-name order, with the read of `check_flow`. The lines are those of `check`, with action `retest`. A target that is not in the scope file is not run, gets no line and is listed by name in `skipped` in the response.
    *   With no pair to run, the gateway writes the one line of a scope file with no target (`no_target`), action `retest`, with `skipped` added to its `outputs`.
    *   The response is the one of `check`, `{"ok":true,"lines":[...],"skipped":[<names>],"fingerprint"}`. A failed write is `record_failed`, and no further read runs.
*   **`seawall status`** also counts the check lines with action `retest`, so that it lists a returned weakness (CUJ 5). Lines with action `fix_plan` still do not count.
*   **`seawall retest [--socket <path>]`.** It sends `{"op":"retest"}` through the exchange of `check`, with its limits: a write timeout of 60 seconds, a read timeout of 7260 seconds and a response line of at most 16 MiB. It prints the lines of `check`, then `skipped: <name>` for each skipped target, and the fingerprint. A refusal prints `retest refused: <reason>`. JSON: the gateway's response with any missing `error`, `detail` and `fingerprint` set to null. Exit 0 when every entry is `clean`, also with no entry. Otherwise exit 1, so the unit of the timer ends with an error in the system journal (CUJ 5). The code is in `crates/cli/src/main.rs`, next to `check`, and shares its response checks.
*   **The timer.** `packaging/seawall-retest.service`: `Type=oneshot`, `User=seawall-retest`, `ExecStart=/usr/local/bin/seawall retest`, `TimeoutStartSec=7320` (the read timeout of the command plus a minute), `After=seawall-gatewayd.service`, and the hardening of the gateway unit that applies to a client of a Unix socket. `packaging/seawall-retest.timer`: `OnCalendar=daily`, `RandomizedDelaySec=1h`, `Persistent=true`. `packaging/sysusers.conf` gets the user `seawall-retest` (home `/var/lib/seawall`, shell `/usr/sbin/nologin`, no password) and `m seawall-retest seawall-operators`, so the gateway gives it the operator role. The gateway reads roles from the user database, not from the groups of the process, so a group in the unit is not enough.
*   **`seawall uninstall [--root <dir>]`.** It runs as root on the tool's machine. `--root`, default `/`, is put before every path, and is passed to `userdel --root` and `groupdel --root`, so the tests run in a temporary folder. With `--root /` and an effective user that is not root, it refuses with `not_root` and changes nothing. In this order:
    1.  It reads the scope file and the record, when they exist, before it removes anything. It lists each `placed` line with no `removed` line of the same `target` and `corr`, and the target names of the scope file. A record that cannot be read is named in the output and does not stop the run.
    2.  For each of `seawall-retest.timer`, `seawall-gatewayd.service` and `seawall-executord.service` whose unit file exists under `etc/systemd/system/`, `systemctl disable --now <unit>`.
    3.  It removes, when they exist: the four unit files and `systemctl daemon-reload` after them, `etc/seawall/`, `var/lib/seawall/keys/`, `etc/sysusers.d/seawall.conf`, the users `seawall-retest`, `seawall-exec` and `seawall-gw` (each with `userdel`, which also removes the group of its name), the groups `seawall-operators` and `seawall-approvers` (`groupdel`), then `usr/local/bin/seawall-gatewayd`, `usr/local/bin/seawall-executord` and `usr/local/bin/seawall` last. A user or a group exists when `etc/passwd` or `etc/group` under the root names it, where `systemd-sysusers` writes them.
    4.  It keeps `var/lib/seawall/record/`, because the record must stay checkable without the tool (CUJ 6), and says so, with the commands to export or anchor it first and then remove it by hand. Its files keep their numeric owner and group, so after the uninstall only root can read them.
    5.  It prints the commands that remove the items of "What the tool places on a target" on each target, the same for every target: `userdel -r seawall-read`, `userdel -r seawall-write` (which remove the home folders with their key files), `rm -f /usr/local/sbin/seawall-helper /etc/sudoers.d/seawall` and `rm -rf /var/lib/seawall-target`. It reverses nothing ("Non-Functional Requirements"): a step that stays applied stays, and the saved states are removed with their folder. The transient timers need no command: `confirm` or their firing unloads them.
    *   Output: `removed <path>` or `removed user <name>` or `removed group <name>` for each item that it removed, in order, or `nothing to remove` when it removed nothing. Then `kept <record folder>`, the `placed` lines without a `removed` line, and the target commands. JSON: `removed` (the list of items), `kept`, `placed` and `target_commands`. A failed command or removal stops the run with `uninstall_failed`, the item and the error in `detail`, after the lines of what it removed so far, exit 1. A second run after a failure goes on from there. Otherwise exit 0. The last line is the fingerprint of the record, or `fingerprint: unknown` when it cannot be read.
    *   The code is in a new module `crates/cli/src/uninstall.rs`.

## Change targets

- [ ] crates/gateway/src/retest.rs (create): the closed pairs from the record lines, as a pure function over `serde_json::Value` lines, with a module comment that names the design sections. Unit tests: a finding then a clean line closes the pair, a finding then an applied plan of the pair closes it, a finding alone and a clean alone do not, an applied plan of another pair does not, a `fix_plan` line of the pair counts, a pair stays closed after a later finding, a reversed plan leaves it closed, and lines of other kinds, components or actions do not count.
- [ ] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): `Verdict::Retest`, `retest` out of the operations that are `not_available`, the read of the record under the writer lock, the run of the chosen check files with action `retest` (the loop of `check_files` takes the list of check files for each target, so `check` keeps its lines), `skipped`, `record_unreadable` and the module comment. Unit tests of `decide` for `retest` and both roles.
- [ ] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify), against the test SSH server: CUJ 5, where `check` gives a finding, a second `check` with the weakness gone gives `clean`, and `retest` with the weakness back gives `finding` with action `retest` and runs only that check file. Also `retest` with no closed finding (one line, empty `lines`), a closed pair whose target left the scope file (`skipped`), a target that fails the gate, `scope_file_invalid`, and `retest` while stopped. The cases that expect `retest` to be `not_available` change.
- [ ] [crates/gateway/README.md](../../../crates/gateway/README.md) (modify): `retest.rs` in the files and the new test cases.
- [ ] [crates/cli/src/main.rs](../../../crates/cli/src/main.rs) (modify): the `Retest` and `Uninstall` subcommands, `mod uninstall;`, `retest` through the exchange of `check`, and `status` with action `retest`. Parser unit tests for both commands, `--json` before and after the command word, and `retest` with a word exits 2.
- [ ] crates/cli/src/uninstall.rs (create): the steps of the decision above. Unit tests: the paths under a root, the user and group lookup in `etc/passwd` and `etc/group`, and the `placed` lines without a `removed` line.
- [ ] [crates/cli/tests/cli_tests.rs](../../../crates/cli/tests/cli_tests.rs) (modify): `retest` against the fake gateway, with the request line it got, for all clean, a finding (exit 1), `skipped`, a refusal, no gateway and a bad response, in text and `--json`. `status` with a `retest` line that changes a state. `uninstall --root <temporary folder>` with every item laid out, fake `etc/passwd` and `etc/group`, and stub `systemctl`, `userdel` and `groupdel` first on `PATH` that log their arguments: the removed items and their order, the kept record, the `placed` lines, the target commands, the logged commands, and a second run that prints `nothing to remove` and logs no command. Also a stub that fails (`uninstall_failed`, exit 1) and a missing scope file and record.
- [ ] [crates/cli/README.md](../../../crates/cli/README.md) (modify): the two commands, `uninstall.rs` and the new test cases.
- [ ] packaging/seawall-retest.service and packaging/seawall-retest.timer (create), [packaging/sysusers.conf](../../../packaging/sysusers.conf) (modify): as in the decision above.
- [ ] [scripts/tests/test_packaging.sh](../../../scripts/tests/test_packaging.sh) (modify): the retest service runs `/usr/local/bin/seawall retest` as `seawall-retest`, the user is in `sysusers.conf` with a `m` line for `seawall-operators`, `TimeoutStartSec` is above the read timeout of `retest` in crates/cli/src/main.rs, and the timer names the service.
- [ ] [docs/install.md](../../../docs/install.md) (modify): a step that installs and enables the retest service and timer, the three units and the new user in the layout table and in step 2, and a section "Uninstall" with `sudo seawall uninstall`, what it removes, what it keeps and the target commands.
- [ ] [docs/agents.md](../../../docs/agents.md) (modify): sections for `seawall retest` and `seawall uninstall` with their output, JSON and exit codes, the table of "The command line", the lines that say `retest` and `uninstall` come later or that `retest` is `not_available`, a section for the `retest` operation, the exit-code table, and that an agent never runs `uninstall`.
- [ ] [docs/designs/seawall.md](../../designs/seawall.md) (modify): "Re-test" with the closed finding, the operation and the timer. "Processes on the tool's machine": the `retest` operation. "Non-Functional Requirements", Uninstall: it also removes the tool's own files on the tool's machine, keeps the record and still reverses nothing on a target. "5. `crates/gateway/`", "7. `crates/cli/`" (drop "come in a later task", add both commands and their tests) and "8. `packaging/`" (the two units and the user). docs/evidence-schema.md too when it lists the actions of a check line.
- [ ] Writing audit (rule 18) of crates/gateway/README.md, crates/cli/README.md, docs/install.md, docs/agents.md and docs/evidence-schema.md when it changes: better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full on each changed document, with the fixes of each skill in before the next runs. Findings, or "no finding", for each document and each skill under "## Writing audit".
- [ ] Checks: `cargo fmt --all --check`, `cargo clippy -p gateway -p cli --all-targets --locked -- -D warnings`, `cargo test -p gateway -p cli --locked`, `shellcheck` and a run of scripts/tests/test_packaging.sh, `scripts/check_docs.py`, then `scripts/check.sh` before the diff review.

## Test plan

*   `cargo test -p gateway`: the unit tests of `retest.rs` and `decide`, and the cases of gateway_tests.rs above, with CUJ 5 as the acceptance case "a weakness that returns after a fix is reported again by retest". They use the test SSH server on `127.0.0.1` and keys made for the test.
*   `cargo test -p cli`: the parser and `uninstall.rs` unit tests and the cases of cli_tests.rs above. The acceptance case "a second run is a no-op" is the second `uninstall` run. Every `uninstall` test uses `--root` in a temporary folder and stubs on `PATH`, never the real `/`, `systemctl` or user database.
*   scripts/tests/test_packaging.sh, in step 9 of `scripts/check.sh`.
*   `scripts/check.sh` before the diff review.

## Pre-review exclusions

*   No range run: the M2 range test is a later task, and CUJ 5 on the range comes with it.
*   No component writes `placed` or `removed` lines today, so the list of `uninstall` is empty on a real record. The target commands remove every saved state anyway. A writer of those lines is a follow-up.
*   `uninstall` does not remove the record and does not touch a target. The design gives the target items to the operator, and the helper has no mode that removes them.
*   No message to anyone when a weakness returns: the first slice sends none (CUJ 5).
*   No new external dependency.

Spec review: required

## Handoff

*   Step done: checklist.
*   Head: the checklist commit on 52712fa.
*   Next step: spec review round 1.
*   Files to read: docs/tasks/test-2349/egm_lite_checklist.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
