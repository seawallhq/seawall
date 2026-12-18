# Checklist: M1-D command line check and status

Macro task: 01a28990-30eb-7754-b701-5e0b514f9b6c
Task id: test-2340
Branch: task/test-2340
Review baseline: 42bf95b213ff1928499ae305cc4e7dfe9403b42e
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Detailed Implementation Plan", "7. `crates/cli/` (M0 to M2)" (the Output rules of the M0 commands, `scope check`, the evidence commands and `cli_tests.rs`), "3. `crates/evidence/` (M0)", "Record" (line format, kinds and states, tamper evidence) and "Processes on the tool's machine" (the `check` bullet: its response, its states and its worst-case time of n × 360 seconds)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency)

## Goal

Add `seawall check [--target <name>]` and `seawall status` to `crates/cli`, each with `--json`, under the output rules of the M0 commands.

## Dependency

M1-C (TEST-2339, the gateway operation `check`) merged to `main` as 42bf95b, the review baseline, where the branch starts. No other dependency.

## seawall check

*   Usage: `seawall check [--target <name>] [--socket <path>]`. `--socket` defaults to `/run/seawall/gateway.sock`, as for `scope check`. The design names the option `--target`, so `check` takes no positional name, unlike `scope check`.
*   Request: `{"op":"check"}`, or `{"op":"check","target":"<name>"}` with `--target`. One request line, one response line, through the same socket exchange as `scope check`.
*   Timeouts: the write has a timeout of 60 seconds. The read has one of 7260 seconds: 20 targets, the design size, at the gateway's bound of 360 seconds each, plus a minute. The exchange takes the read timeout as an argument, so `scope check` keeps 660 seconds.
*   Response size: the exchange also takes the size limit and the timeout hint as arguments. `scope check` keeps 1 MiB. `check` has 16 MiB: 20 targets × 12 reads × 64 KiB of `detail` (`MAX_OUTPUT` in `crates/gateway/src/read.rs`) is 15 MiB, plus room for the JSON. The `seawall check` section of `docs/agents.md` states the limit.
*   Timeout hint: after a timeout, `scope check` keeps "seawall evidence verify shows the record", and `check` says that `seawall status` shows the states that the gateway has written so far.
*   Response form, else `bad_response`: the `scope check` rules for `ok`, `error` and `fingerprint`, and when `ok` is true, `lines` is an array whose entries are objects with `target` a string, `check` a string or null, `state` a string and `reason` a string or null. `results` is passed through and not checked. A response over the 16 MiB limit is `bad_response`, a failed connection or a timeout `gateway_unreachable`, as for `scope check`.
*   Text output: one line per entry of `lines`, in response order: `<target> <check> <state>` or `<target> <check> <state> <reason>`. A gate entry, whose `check` is null, prints `-` in place of the check id, because a target name and a check id hold no space, a fixed mark keeps four columns, and no check id (`^[a-z0-9][a-z0-9-]{0,63}$`) can be `-`. Then `fingerprint: <fp>`.
*   Refusal (`ok` false): standard error has `seawall: check refused: <reason>`, and the fingerprint of the refusal is the last line. A refusal with no `fingerprint`, such as `{"ok":false,"error":"record_failed"}` when a record write fails, also partway through a `check` after lines were written, prints `fingerprint: unknown`, and JSON null, as the design's tamper-evidence rule says.
*   JSON output: the gateway's response with any missing `error`, `detail` and `fingerprint` set to null, as for `scope check`.
*   Exit: 0 when every entry of `lines` is `clean`, also when `lines` is empty (a scope file with no target). 1 when an entry is `finding`, `check_failed` or `refused`, and for a refusal, `gateway_unreachable` or `bad_response`. 2 for a usage error, from clap.

## seawall status

*   Usage: `seawall status [--record <dir>]`. `--record` defaults to `/var/lib/seawall/record`, as for the evidence commands. The command reads the record folder itself and does not use the socket: the gateway's `status` operation stays `not_available` in this task, and the record holds every check line already.
*   Read: the command checks the chain and reads the lines in one pass, with a new function of the evidence crate, `read_chain(dir, f)`, that calls `f` with each parsed line and returns the last fingerprint. `status` keeps only the latest line of each pair, so its memory does not grow with the record. With two separate calls to `verify_chain` and `read_all`, a gateway append between them gives lines that the fingerprint does not cover. When the first read fails, it reads once more after 100 ms, as the evidence commands do. A record that does not verify gives `record_io`, `record_malformed` or `record_broken`, prints no state and exits 1.
*   Selection: the lines with `kind` `check`, `component` `gateway`, `action` `check`, a string `target` and a string `outputs.check`, so one line per check file and target. A reason that is not a string counts as null. The latest such line, by record order, gives the state of each pair of `target` and `check`. `scope_check` lines, gate lines of `check` (no `outputs.check`), the `{"targets":0}` line and refusal lines do not count.
*   Text output: one line per pair, sorted by target name and then check id: `<target> <check> <state>` or `<target> <check> <state> <reason>`, with `outputs.reason` as the reason. Then `fingerprint: <fp>`, the last fingerprint of the record that was read, 64 zeros for an empty record, as `evidence verify` gives.
*   JSON output: `{"ok":true,"error":null,"detail":null,"checks":[{"target":<name>,"check":<id>,"state":<state>,"reason":<reason or null>,"seq":<seq>,"time":<time>}...],"fingerprint":<fp>}`, in the text order. `seq` and `time` name the line, so an agent can find it in the record. A record that does not verify gives the failure form of the evidence commands, with no `checks`: `{"ok":false,"error":"record_broken","detail":<text>,"fingerprint":null}`. The `seawall status` section of `docs/agents.md` states both forms.
*   Exit: 0 when every pair is `clean`, also when there is none (no `check` has run). 1 when a pair is `finding`, `check_failed` or `not_checked`, or the record does not verify. 2 for a usage error.

## Change targets

- [x] [crates/evidence/src/lib.rs](../../../crates/evidence/src/lib.rs) (modify): `pub fn read_chain(dir, f: impl FnMut(Value)) -> Result<String, Error>`, the checks of `verify_chain` and a call of `f` with each parsed line in one pass over the files. `verify_chain` and `read_all` keep their behavior. Unit or chain tests: on the fixed sample, `read_chain` passes the lines of `read_all` to `f` and gives the fingerprint of `verify_chain`, and on a broken record it gives the error of `verify_chain`.
- [x] [crates/evidence/tests/chain_tests.rs](../../../crates/evidence/tests/chain_tests.rs) (modify): the two `read_chain` cases above.
- [x] [crates/cli/src/main.rs](../../../crates/cli/src/main.rs) (modify): `Command::Check { target, socket }` and `Command::Status { record }` in clap, `check` and `status` in `main`, the read timeout, the size limit and the timeout hint as arguments of `exchange` with the constants of the two commands, the `check` response check and its `Outcome`, the `status` selection and its `Outcome`, and the module comment that names the commands. Unit tests: the parse of `check` with and without `--target` and of `status` with its default, the `check` outcome of a finding, clean and empty `lines`, a gate entry, a refusal, a `record_failed` refusal with no `fingerprint` (fingerprint null) and malformed `lines` entries, and the `status` selection from a list of lines: the latest line wins, the lines that do not count are left out (also a line whose `target` is not a string), a reason that is not a string counts as null, the sort order and the exit code.
- [x] [crates/cli/tests/cli_tests.rs](../../../crates/cli/tests/cli_tests.rs) (modify): against the fake gateway socket, `check` with all lines `clean` (exit 0, the request has no `target`), with a finding and a gate entry (exit 1, the text lines and the fingerprint), with `--target` (the request carries it), a refusal, no gateway, a bad response, a valid response over 1 MiB that still parses, and `--json` of each form. Against a record written with `evidence::Writer`, `status` with two `check` runs where the later run changes a state (the latest wins), with `scope_check` and gate lines that do not count, an all-clean record (exit 0), an empty record (exit 0, 64 zeros), a broken record (`record_broken`) and a missing folder (`record_io`), each in text and `--json`.
- [x] [README.md](../../../README.md) (modify, rule 18): in "State of the project", a bullet for the M1 checks, `seawall check` and `seawall status`, and the sentence "The tool does not yet check targets for weaknesses or fix them ..." says that the fixes are still M2 work.
- [x] [docs/install.md](../../install.md) (modify, rule 18): step "9. Check the targets" runs `seawall check` after `seawall scope check`, as CUJ 1 of the design says, with one sentence on what it prints.
- [x] [crates/cli/README.md](../../../crates/cli/README.md) (modify, rule 18 and the acceptance criterion): the crate implements the M0 commands and the M1 commands `check` and `status`. The `src/main.rs` bullet lists both.
- [x] [crates/evidence/README.md](../../../crates/evidence/README.md) (modify, rule 18): `read_chain` in the `src/lib.rs` bullet.
- [x] [docs/agents.md](../../agents.md) (modify, rule 18 and the acceptance criterion): the first paragraph names the M1 commands `check` and `status`, adds `status` to the commands that read files and not the socket, and says that the gateway operation `status` stays `not_available` while the command `seawall status` reads the record itself. The command table gets `seawall check` and `seawall status`, and the count of commands changes. The line "M0 has no other command ..." says the M2 commands are not in the code. The exit-code table says that for `check` and `status` exit 0 means every result is `clean`. The reasons of the record name `status` among the commands that read the record. New sections "seawall check" and "seawall status" with the usage, the arguments, the timeouts, the text and JSON forms, the reasons and the exit codes above. The table of operations keeps `status` as `not_available`, and the `status` section says that the command reads the record itself.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18): in "7. `crates/cli/`", the `src/main.rs` bullet says how the M1 commands work too, with one bullet for `check [--target <name>]` and one for `status` with the rules above, and the exit rule names `check` and `status` next to `scope check`. The `cli_tests.rs` bullet names the M1 cases. In "3. `crates/evidence/`", the `src/lib.rs` bullet names the one-pass read. No other section changes.
- [x] Section "Writing audit" of this checklist (fill during exec): `README.md`, `docs/install.md`, `docs/agents.md`, `crates/cli/README.md` and `crates/evidence/README.md` are user-facing, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per document and skill.
- [x] Run `cargo fmt --all --check`, `cargo clippy -p cli -p evidence --all-targets --locked -- -D warnings`, `cargo test -p cli -p evidence --locked`, `scripts/tests/test_packaging.sh` (it reads the default socket of the command line) and `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p evidence --locked`: `read_chain` agrees with `read_all` and `verify_chain` on the fixed sample and fails as `verify_chain` does on a broken record.
*   `cargo test -p cli --locked`: the unit tests of `main.rs` and `tests/cli_tests.rs` with the `check` cases against the fake gateway socket and the `status` cases against records from `evidence::Writer`.
*   `cargo test --workspace --locked` in `scripts/check.sh`: the gateway and the checks crate are unchanged and their tests still pass.

## Pre-review exclusions

*   No gateway change: the gateway's `status` operation stays `not_available`. `seawall status` reads the record, which the operators can read, as the evidence commands do. A gateway `status` operation, if one is needed for M2, is a later task.
*   `status` does not read the scope file, so a target removed from it keeps its last state in the output. The record is the source, and the line's `seq` and `time` show its age.
*   `status` leaves out gate refusals and failed gates, which have no check id. `seawall check` and `seawall scope check` show them, and the record keeps them.
*   No range run here: the M1 range run of the four check files is a later task.
*   The two P3 follow-ups of TEST-2339 in [followups.md](../test-2339/followups.md) touch the gateway's tests only and stay as they are.

## Writing audit

Each skill ran on the text that this task added or changed in each document.

*   `README.md`: better-writing: no finding. no-ai-slop (detect, then edit): no finding. humanizer: no finding.
*   `docs/install.md`: better-writing: no finding. no-ai-slop (detect, then edit): no finding. humanizer: no finding.
*   `docs/agents.md`: better-writing: two sentences over the 22-word limit of a concept page, in "seawall status" (the line selection and the text form). Each became two sentences. no-ai-slop (detect, then edit): no finding. humanizer: no finding.
*   `crates/cli/README.md`: better-writing: no finding. no-ai-slop (detect, then edit): no finding. humanizer: no finding.
*   `crates/evidence/README.md`: better-writing: no finding. no-ai-slop (detect, then edit): no finding. humanizer: no finding.

Spec review: required

## Handoff

*   Step done: verdict fix. Round 1 of diff-review.md passed with [✅ LGTM], so it now ends with "Final verdict: LGTM" (rule 4, rule 13).
*   Code review head: 50acad8d1f05019bae850e390f0eea2a6af299a7. Nothing outside the records folder changed after bffbb5a.
*   Head: this commit (`git log -1` on task/test-2340).
*   Next step: the pull request is ready to merge.
*   Files to read: docs/tasks/test-2340/diff-review.md, docs/tasks/test-2340/code-review.md, docs/tasks/test-2340/followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
