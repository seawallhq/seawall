# Checklist: M0-R Documentation ready for agents

Macro task: 01a2843f-5438-75dd-83ff-b05924bee86f
Task id: test-2331
Branch: task/test-2331
Review baseline: 3dab3c16ce52301c34e0f825c9ffebc016ad9d83
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (the gateway, roles, messages and `scope_check` bullets), "Record" (its "Tamper evidence" and "Format document" items), "7. `crates/cli/` (M0 to M2)" (the command line), "Target Files to Create/Modify" > "1. Repository root (M0)" and "10. `docs/`". [docs/evidence-schema.md](../../evidence-schema.md), for `scripts/verify_chain.py`
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 12 (Small tasks), rule 13 (Only P0 and P1 block, for `followups.md`), rule 18 (Documentation is part of the change, with its writing audit)

## Goal

Make the documentation usable by agents as well as people. Agents that work on the repository find the rules through `CLAUDE.md`, a short README in each folder with code, and an `llms.txt` index. Agents that operate Seawall for a user find in `docs/agents.md` every command of `seawall`, the gateway socket protocol, what an agent can do and what it leaves to a person, and how it checks its own work. The task documents the code on `main` and changes no code.

## Checked on 2026-12-18

*   The two tasks this one depends on have merged to `main`: M0-K, the command line (TEST-2323, aa13d92), and M0-Q, the writing audit (TEST-2330, bdb33e2). The branch starts at 3dab3c1.
*   The command line is `crates/cli/src/main.rs` (clap). Its commands at the baseline: `init`, `scope check`, `evidence verify`, `evidence export <dir>` and `evidence anchor <file>`, with a global `--json`. The M1 and M2 commands of the design are not in the code, so `docs/agents.md` leaves them out.
*   The gateway (`crates/gateway/src/main.rs`) knows the ten operations of the design. It serves only `scope_check`, and refuses the others with `not_available`. Its refusal reasons are `line_too_long`, `no_role`, `malformed_request`, `unknown_operation`, `not_allowed`, `not_available` and `record_failed`, plus `scope_file_invalid` and `not_in_scope` for `scope_check`.
*   Every `seawall` command at the baseline accepts `--json`. `scripts/verify_chain.py` has only `--anchor` and the record folder, and prints for people only.
*   No `CLAUDE.md`, `llms.txt`, `docs/agents.md` or README exists in `crates/`, `crates/cli/`, `crates/evidence/`, `crates/gateway/`, `helper/` or `scripts/`. `range/README.md` exists, names its design section and describes the range scripts.
*   `scripts/check_docs.py` checks every Markdown file that git lists, so it checks the new READMEs, `CLAUDE.md` and `docs/agents.md`. It does not read `llms.txt`.

## Change targets

- [ ] `CLAUDE.md` (create): a few lines that send the reader to [AGENTS.md](../../../AGENTS.md) and to `llms.txt`. No copy of any rule.
- [ ] `llms.txt` (create): the llms.txt convention. An H1 with the project name, a one-line summary in a blockquote, then H2 sections with one Markdown link and one line for each document: `README.md`, `AGENTS.md`, `CLAUDE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/agents.md`, `docs/designs/seawall.md`, `docs/evidence-schema.md`, `docs/dagger-pilot.md`, `helper/install.md`, `range/README.md` and each new README. Links are repository-relative. A shell check compares its link list with `git ls-files '*.md'` outside `docs/tasks/` and `.claude/`.
- [ ] `docs/agents.md` (create): how an agent drives Seawall for a user, from the code at the baseline.
    *   Each `seawall` command (`init`, `scope check`, `evidence verify`, `evidence export`, `evidence anchor`): its arguments and defaults, its output with and without `--json` (the JSON fields), its error reasons and its exit codes (0, 1, 2), from `crates/cli/src/main.rs` and its tests.
    *   The gateway socket protocol: the default socket path, one JSON object per line, the request fields (`op`, `target`), the response fields (`ok`, `error`, `targets` with `target`, `state`, `reason` and `fingerprint`, and `fingerprint`), the refusal reasons in the order the gateway checks them, the line and connection limits and timeouts, and the roles. Operations that the gateway refuses as `not_available` are listed as such, and nothing that the code lacks is described as working.
    *   What an agent can do and what it leaves to a person: an agent never approves a plan, and the approver role is a person (design, "Processes on the tool's machine"). An agent's user belongs in the operators group only.
    *   How an agent checks its own work: the `fingerprint` of each response and the last line of each command, `seawall evidence verify`, `scripts/verify_chain.py` with `--anchor` and its exit codes, and the exit codes of `seawall`.
    *   Output for people only: a section that names each command that has no machine-readable output, at least `scripts/verify_chain.py`, and points to the follow-up.
- [ ] READMEs (create), each short: what the folder holds, its entry points, how to test it with a command that runs as written, and the design section it implements. Each names only real files.
    *   `crates/README.md`: the three crates and `cargo test --workspace --locked`.
    *   `crates/cli/README.md`: `seawall`, `src/main.rs`, `tests/cli_tests.rs`, `cargo test -p <package> --locked` with the package name from its `Cargo.toml`, design "7. `crates/cli/`", and a link to `docs/agents.md`.
    *   `crates/evidence/README.md`: the library, `src/lib.rs`, `src/event.rs`, `src/writer.rs`, `tests/chain_tests.rs` and `tests/sample/`, its test command, design "Record" and "3. `crates/evidence/`", and `docs/evidence-schema.md`.
    *   `crates/gateway/README.md`: `seawall-gatewayd` and its arguments, `src/main.rs`, `src/scope.rs`, `src/read.rs`, `tests/gateway_tests.rs`, its test command, design "Processes on the tool's machine" and "5. `crates/gateway/`".
    *   `helper/README.md`: `seawall-helper`, `sudoers.d/seawall`, `install.md`, `tests/refused_input.sh` and how to run it, design "The helper" and "2. `helper/`".
    *   `scripts/README.md`: `check.sh`, `check_docs.py`, `verify_chain.py`, `merge.sh`, `rebase-clean.sh`, `setup-hooks.sh`, `lib/git-env.sh` and `tests/`, how to run `check.sh` and one test, and the AGENTS.md sections and design items each one serves.
    *   [range/README.md](../../../range/README.md) (modify only where a part is missing): it already names its design section and scripts. Add its entry points or test command only if the exec step finds them missing.
- [ ] [README.md](../../../README.md) (modify, rule 18): the "Links" list gets `docs/agents.md` and `llms.txt`.
- [ ] [seawall.md](../../designs/seawall.md) (modify, rule 18): "1. Repository root (M0)" lists `CLAUDE.md` and `llms.txt`, and "10. `docs/`" lists `docs/agents.md`. The folder READMEs go in a bullet under the section of their folder. No other section changes.
- [ ] `followups.md` (create): one follow-up for a machine-readable output (`--json`) of each command that prints for people only, at least `scripts/verify_chain.py`. No command line changes in this task.
- [ ] Writing audit (rule 18) of each new or changed user-facing document: `CLAUDE.md`, `docs/agents.md`, `README.md`, the six new READMEs and `range/README.md` if it changes. For each, run better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, in full, and record the findings and what changed, per document and skill, under `## Writing audit` below. `llms.txt` is not Markdown, but it gets the same audit, recorded the same way.
- [ ] Fact check of `docs/agents.md` against the code: every command, argument, default, JSON field, error reason, exit code and socket operation in the document is found in `crates/cli/src/main.rs`, `crates/gateway/src/main.rs` or `scripts/verify_chain.py`, and every one of those in the code is in the document. Record the result under "Writing audit".
- [ ] Targeted checks: `scripts/check_docs.py`, each README's test command run as written, the llms.txt link check.
- [ ] Run the full `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>`, with no `-dirty` and no `tool-skips=`.

## Test plan

*   `scripts/check_docs.py` passes on every changed Markdown file.
*   The test command of each new README runs as written from the folder or root it names, and passes.
*   Every path that a new README or `llms.txt` names exists: a shell loop with `test -e` over the extracted paths.
*   The fact check of `docs/agents.md` finds no command, field, reason or exit code outside the code, and none of the code missing from the document.
*   `git grep -n -i -e claude -e anthropic -- CLAUDE.md llms.txt docs/agents.md '*README.md'` finds only the file name `CLAUDE.md` and the tool names that read it, never an attribution (rule 10).
*   "Writing audit" has an entry for each audited document and each of the three skills.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Blind-spot risks

*   None open. Every fact that `docs/agents.md` states comes from code in this repository.

## Pre-review exclusions

*   No code changes: the Macro task forbids changes to the command line. A missing `--json` goes to `followups.md`.
*   No README for `docs/`, `.github/`, `.githooks/` or `.claude/`: the Macro task asks for the folders with code only, and `.claude/` is out of rule 18's audit.
*   `AGENTS.md` does not change. `CLAUDE.md` points to it, as the Macro task says.
*   No gate file changes, so the checklist has no `## Gate changes` section. No dependency changes (rule 20).

## Spec gating

Rule 3 asks for no spec review: the change adds and edits documentation only, with no production code file, no async or concurrent code and no public API change, and the checklist has no `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag. `docs/agents.md` describes the existing command line and socket protocol and does not change them.

---

### 🔍 Assumption Lifecycle Legend:

-   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
-   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.

Spec review: not required

## Handoff

*   Step done: checklist.
*   Head: the commit "docs: checklist of TEST-2331" on task/test-2331, on base 3dab3c16ce52301c34e0f825c9ffebc016ad9d83.
*   Next: build (egm-lite section 3), with the writing audit of rule 18; no spec review.
*   Read: this checklist; crates/cli/src/main.rs; crates/gateway/src/main.rs; scripts/verify_chain.py; design "Processes on the tool's machine" and "7. `crates/cli/`".
