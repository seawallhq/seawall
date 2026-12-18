# Checklist: M2-E command line fix, stop and resume

Macro task: 01a28a4e-22a5-7f06-bea5-ccf883fe716f
Task id: test-2348
Branch: task/test-2348
Review baseline: 5653113078c5cde562f3dbc355f1861df80781bc
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Vocabulary" (Fix card), "CUJ 2: Approve and apply a reversible fix", "CUJ 3: A fix that can cut the tool's access", "The helper" (the step forms, `reverse`), "Closed lists" (step types, health types), "Check files" (the class table), "Processes on the tool's machine" (`fix_plan`, `fix_approve`, `fix_reverse`, Stop, Roles, Messages), "Detailed Implementation Plan" and "7. `crates/cli/` (M0 to M2)"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: M2-D TEST-2347 is on `main` at 5653113), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions: no new external dependency), "Lessons from earlier repositories" (tests stay away from real servers and the user's SSH keys)

## Goal

Add the commands `seawall fix plan`, `seawall fix approve`, `seawall fix reverse`, `seawall stop` and `seawall resume` to crates/cli. Each sends one request to the gateway socket, through the exchange of `scope check` and `check`, with `--json` and the output and exit-code rules of the M0 commands. `fix plan` prints the fix card.

## Dependency

M2-D (TEST-2347, recovery, `stop` and `resume` in the gateway, commit 5653113) is on `main`, and so are M2-C (TEST-2346, the fix operations, 3f92b2a) and the executor (TEST-2344). The branch starts at 5653113, the review baseline. The gateway operations `fix_plan`, `fix_approve`, `fix_reverse`, `stop` and `resume` are built. No code of an unmerged task is needed.

## Decisions

*   **The command lines.** Each takes `--socket <path>`, default `/run/seawall/gateway.sock`, and the global `--json`:
    *   `seawall fix plan <target> <check> [<argument>]` sends `{"op":"fix_plan","target","check","argument"}`, with `argument` null when it is left out. The design names it `fix plan <finding>`. A finding is one target, one check id and one argument, the three fields of `fix_plan`, so the command takes them as three words. The argument of a finding is the `argument` of a result with state `finding` in `seawall check --json`.
    *   `seawall fix approve <plan>` sends `{"op":"fix_approve","plan_id"}`. `seawall fix reverse <plan>` sends `{"op":"fix_reverse","plan_id"}`.
    *   `seawall stop` sends `{"op":"stop"}`. `seawall resume` sends `{"op":"resume"}`.
    *   The command line does not check the form of a plan id or a check id. The gateway refuses a bad one (`unknown_plan`, `unknown_check`).
*   **Limits.** The write timeout is the 60 seconds of every command. The read timeouts follow the gateway's own bounds, plus a minute:
    *   `fix plan`: 420 seconds. The gate and one check file on one target take at most the 360 seconds of a target in `check`.
    *   `fix approve`: 570 seconds. An executor request takes at most 240 seconds (a write of 60 and a read of 180). A run is `apply`, the health checks (`ssh_reconnect` 20 and `tcp_connect` 10, at most both), then `confirm` or `reverse`: 240 + 30 + 240 = 510.
    *   `fix reverse`: 300 seconds, one executor request.
    *   `stop` and `resume`: 60 seconds, one record write.
    *   The longest response line is 1 MiB for each. One check file on one target reads at most 9 facts of 64 KiB of `detail`.
    *   After a timeout, the text of `gateway_unreachable` says that the gateway can still be running the request, and that the record shows the lines that it wrote (`seawall evidence verify` and the record files). For `fix approve` and `fix reverse`, it says that the plan can be running, and that the plan id's `outcome` line in the record gives its end.
*   **The fix card.** An accepted `fix_plan` response prints, in this order:
    *   The check lines of `lines`, in the text form of `check`.
    *   `plan: <plan id>`, `target: <target>` (from the command line, since the plan object holds no target) and `finding: <check> <argument or ->`.
    *   `what changes: <text>` and `what can break: <text>`, from a table of the three step types of "Closed lists", with the words of `params`. `ssh_disable_password_login`: password login over SSH is turned off, and a person or a program that signs in with a password can no longer sign in. `account_lock <name>`: the account's password is locked and the account expires, so SSH refuses it a key login too, and every sign-in as `<name>` stops. `firewall_restrict_port <port> <allowed>`: only the allowed addresses can open TCP connections to the port, in the running ruleset only, which a reboot removes, and a client of the port from another address is cut off.
    *   One `health check: <type> [<argument>]` line for each entry of `health`, in order, with what it tests and what it does not test. `ssh_reconnect`: a new SSH connection as `seawall-read` with the pinned host key reads the helper checksum. It does not test other accounts, other services or other clients. `tcp_connect <port>`: a TCP connection from the tool's machine to the port opens. It does not test that the service answers, or a client at another address.
    *   `guard delay: <n> seconds`, with the text that the target reverses the step by itself when the tool does not confirm it within the delay (CUJ 3). For a null `guard_delay`: `guard delay: none`, with the text that the step cannot cut the tool's access.
    *   `reverse: seawall fix reverse <plan id>`, by an approver, which restores the state that the helper saved before the step. A failed health check reverses the step by itself.
    *   `approve: seawall fix approve <plan id>`, by an approver, before `<expires>`.
    *   The fingerprint line.
    *   The JSON is the gateway's response, with `target` added and the missing `error`, `detail` and `fingerprint` set to null, as for `scope check`. The card text is not in the JSON: an agent reads the plan fields.
*   **Form checks.** A response that is not of the gateway's form is `bad_response`, as for `scope check`:
    *   Every response: a bool `ok`, a `fingerprint` of 64 lower-case hex when there is one, and a string `error` in a refusal.
    *   `fix_plan` accepted: a `fingerprint`, `lines` in the form of `check`, and `plan` with a string `plan_id`, `check`, `step` and `expires`, a string or null `argument`, `params` an array of strings, a bool `reachability_affecting`, `guard_delay` an integer or null, and `health` an array of objects with a string `health` and a string or null `argument`. A step type or a health type outside the closed lists is `bad_response` too, since the command line and the gateway ship together, with the plan id in `detail`, so the person can still approve it or let it expire.
    *   `fix_approve` and `fix_reverse` accepted: a `fingerprint`, a string `plan_id`, `target` and `state`, and for `fix_approve` `health` an array of objects with a string `health`, a string or null `argument`, a bool `passed`, and a string `reason` when `passed` is false.
    *   `stop` and `resume` accepted: a `fingerprint` and a bool `stopped`.
*   **Text output and exit codes.** The M0 rules hold: the result on standard output, an error on standard error as `seawall: <text>`, and the fingerprint line last.
    *   `fix plan`: exit 0 when the gateway made a plan. `not_a_finding` prints the check lines of `lines`, then `fix plan refused: not_a_finding` on standard error, with exit 1. Every other refusal prints `fix plan refused: <reason>`, with exit 1.
    *   `fix approve`: prints `plan: <id>`, `target: <name>`, `state: <plan state>` and one line `health <type> [<argument>] passed` or `health <type> [<argument>] failed <reason>` for each health check that ran. Exit 0 only for state `applied`. Every other state exits 1, with the full line `seawall: fix approve: plan <id> ended <state>` on standard error.
    *   `fix reverse`: the same lines without `health`. Exit 0 only for state `reversed`. Every other state exits 1, with `seawall: fix reverse: plan <id> ended <state>` on standard error.
    *   `record_failed` with `plan_id` and `state`, after a write that failed after the intent, prints `plan:` and `state:` too, then the refusal on standard error, exit 1.
    *   `stop` and `resume`: `gateway: stopped` or `gateway: running`, from `stopped`, exit 0. A refusal, `not_allowed` for an operator's `resume` included, exits 1.
    *   No gateway, or a timeout, is `gateway_unreachable`, exit 1. A usage error, such as `fix plan` with one word, is exit 2 from clap.
*   **Who runs what.** docs/agents.md says that `fix approve`, `fix reverse` and `resume` are for a person in the approvers group, and that an agent runs `fix plan` and `stop` only and never `fix approve`, `fix reverse` or `resume`. The command line does not check the role: the gateway does, with `not_allowed`.

## Change targets

- [x] crates/cli/src/fix.rs (create): the five commands, their limits, the form checks of their responses and the fix card, with a module comment that names the design sections. Unit tests on response lines: a plan card for each of the three step types (with and without a guard delay, one and two health checks), `not_a_finding` with its lines, a refusal with and without a fingerprint, an unknown step type and an unknown health type (`bad_response` with the plan id), each bad form (a health entry of `fix_approve` with a bad `argument`, and a failed one without a string `reason`, included), `fix approve` for each plan state and its exit code, a failed health check line, `record_failed` with `plan_id` and `state`, `fix reverse` `reversed` and `unknown`, and `stop` and `resume`.
- [x] [crates/cli/src/main.rs](../../../crates/cli/src/main.rs) (modify): `mod fix;`, the `Fix` subcommand with `plan`, `approve` and `reverse`, and `Stop` and `Resume`, each with `--socket`. The shared helpers that `fix.rs` uses (`ask`, `Limits`, `refusal`, the fingerprint and item checks) become `pub(crate)` or take the response form as an argument, with no change to `scope check` and `check`. The module comment names the M2 commands. Parser unit tests: `--json` before and after the new command words, `fix plan` with and without an argument, and the refused command lines (`fix plan` with one word, `fix approve` with none, `stop` with a word) exit 2.
- [x] [crates/cli/tests/cli_tests.rs](../../../crates/cli/tests/cli_tests.rs) (modify), against the fake gateway socket that exists, each case in text and `--json` where the output differs, and each checks the request line that the gateway got:
    *   `fix plan`: a plan of `ssh-password-login` with a guard delay (the card lines, exit 0), a plan of `default-account-unlocked` with an argument and no guard delay, `not_a_finding` with lines (exit 1), the refusals `stopped` and `target_busy` (exit 1), no gateway (`gateway_unreachable`) and a bad response.
    *   `fix approve`: `applied` (exit 0), `reversed` after a failed health check (exit 1), `unknown`, the refusals `not_allowed`, `stopped` and `plan_expired`, and `record_failed` with `plan_id` and `state`.
    *   `fix reverse`: `reversed` (exit 0), `reverse_failed` (exit 1) and the refusals `not_allowed` and `plan_not_applied`.
    *   `stop`: `stopped` true (exit 0) and `record_failed`. `resume`: `stopped` false (exit 0) and the refusal `not_allowed`.
- [x] [crates/cli/README.md](../../../crates/cli/README.md) (modify): the M2 commands in the intro and the files, `fix.rs` in the files, and the new test cases.
- [x] [docs/agents.md](../../../docs/agents.md) (modify): the commands in the table of "The command line" (twelve), a section for each command with its arguments, output, fix card, JSON and exit codes, and that `fix approve`, `fix reverse` and `resume` are for a person. Also the lines that say otherwise today: the page intro, "There is no other command. The commands of M2 in the design, such as `fix plan`, `retest` and `stop`, are not in the code", and "What an agent can do", which names the operations and not the commands. How to find the argument of a finding with `seawall check --json`. The exit-code table of "Output and exit codes": a row 0 entry for each new command (`fix plan`: a plan was made, `fix approve`: state `applied`, `fix reverse`: state `reversed`, `stop` and `resume`: accepted), and in row 1 that for `fix approve` and `fix reverse`, `state` gives the result when `error` is null. In the `stop` section: a `stop` needs a free connection slot of the user (the gateway serves at most 4 connections per user), and the stop is not in force until the command prints `gateway: stopped`.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify): "7. `crates/cli/`": `fix plan <target> <check> [<argument>]`, and a bullet for each M2 command built here with the decisions above (limits, card, form checks, output and exit codes), and the M2 cases of `cli_tests.rs`. `retest` and `uninstall` stay listed as later. In CUJ 2 and CUJ 4, a sentence that a finding is given on the command line as its target, check id and argument.
- [x] Writing audit (rule 18) of crates/cli/README.md and docs/agents.md: the skills better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each in full on each changed document, with each skill's fixes in before the next runs. Findings, or "no finding", for each document and each skill under "## Writing audit".
- [x] Checks: `cargo fmt`, `cargo clippy -p cli --all-targets -- -D warnings`, `cargo test -p cli`, `scripts/check_docs.py`, and `scripts/check.sh` before the diff review.

## Test plan

*   `cargo test -p cli`: the unit tests of `fix.rs` and the parser, and the cases of `cli_tests.rs` above. The tests use temporary folders and a fake gateway on a Unix socket in a thread of the test, never a real gateway, server or SSH key of the user.
*   `scripts/check.sh` before the diff review.

## Pre-review exclusions

*   No `seawall retest` and `seawall uninstall`: the gateway operation `retest` is `not_available`, and both are later tasks.
*   No change to the text output of `seawall check`, which does not print the arguments of a result. The argument of a finding comes from `seawall check --json`. A text line for each finding result is a follow-up.
*   No change to the gateway: every operation that the commands send is built and documented.
*   No role check in the command line: the gateway decides.
*   No range run: the M2 range test is a later task. The CUJ 2 and CUJ 3 runs on the range come with it.
*   No new external dependency.

## Writing audit

*   crates/cli/README.md, better-writing: one sentence over the 22-word limit of a concept page (the tests bullet, 46 words). Split it into two sentences.
*   crates/cli/README.md, no-ai-slop (detect, then edit): no finding.
*   crates/cli/README.md, humanizer: no finding.
*   docs/agents.md, better-writing: eleven sentences over 22 words in the changed text: the page intro, "What an agent can do", the argument of a finding, the read timeouts of `fix plan`, `fix approve` and `fix reverse`, the form checks of `fix plan` and `fix approve`, a refusal row of `fix approve`, the connection slot of `stop` and the `bad_response` row of `stop`. Split each one, and turned the form checks of `fix plan` into a list.
*   docs/agents.md, no-ai-slop (detect, then edit): five colon reveals ("does not check the role: the gateway does", the check id and the plan id forms, "gives null there: leave the argument out", the read timeout of `fix reverse`). Rewrote each as plain sentences.
*   docs/agents.md, humanizer: one repeated word ("still exists ... can still approve"). Changed it to "stays".

Spec review: required

## Handoff

*   Step done: triage of diff review round 1: LGTM, three P3 findings in followups.md.
*   Head: the triage commit on f7ba4415.
*   Next step: open the pull request and the code review.
*   Files to read: docs/tasks/test-2348/diff-review.md, docs/tasks/test-2348/followups.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
