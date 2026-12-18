# Spec review: test-2348

## Round 1

[✅ LGTM]

[P2] Change target docs/agents.md, "Output and exit codes": the checklist updates the command table, the intro and line 31, but not the exit-code table below them. Row 0 names only `scope check`, `check` and `status`. Row 1 says "`error` gives the reason". Under this checklist, `fix approve` with state `reversed`, `failed` or `unknown`, and `fix reverse` with `reverse_failed` or `unknown`, exit 1 with `ok` true and `error` null. So the table becomes wrong for those commands. Fix: add a row 0 entry for each new command (`fix plan`: a plan was made; `fix approve`: state `applied`; `fix reverse`: state `reversed`; `stop` and `resume`: accepted). Say in row 1 that for `fix approve` and `fix reverse`, `state` gives the result when `error` is null.

[P2] Decisions, "Form checks", `fix_approve` accepted: the check covers only a string `health` and a bool `passed` in each health entry. The text line prints `[<argument>]` and `failed <reason>` from the same entry. The gateway sends `argument` (string or null) and `reason` (null for a pass, a string for a fail) (`health.rs` `Outcome::outputs`). Fix: also check that `argument` is a string or null, and that `reason` is a string when `passed` is false. Add one bad-form unit test for each.

[P2] Change target "Writing audit (rule 18)": the item does not plan the three skills that rule 18 requires: better-writing, then no-ai-slop (detect mode first, then edit), then humanizer, each run in full on each changed document, with each skill's fixes in before the next runs. Fix: name the three skills and their order in the item, and record findings or "no finding" for each document and each skill under "## Writing audit".

[P2] Change target docs/designs/seawall.md: the checklist changes the command to `fix plan <target> <check> [<argument>]` in "7. `crates/cli/`" only. CUJ 2 and CUJ 4 still say `seawall fix plan <finding>`. Fix: in CUJ 2 and CUJ 4, either write the three words, or add a sentence that a finding is given on the command line as its target, check id and argument.

[P3] Decisions, "Text output and exit codes": it is unclear whether `fix approve: plan <id> ended <state>` on standard error carries the `seawall: ` prefix that the M0 rule gives every error line. Fix: write the full line, for example `seawall: fix approve: plan <id> ended <state>`.

[P3] Decisions, "Limits": the gateway accepts at most 4 connections per user and closes the rest before it reads a request. So an agent's `seawall stop` sent while 4 of its own `check` or `fix plan` requests run gets "the gateway closed the connection before it answered" (`gateway_unreachable`). Fix: in the `stop` section of docs/agents.md, say that a `stop` needs a free connection slot of the user, and that the stop is not in force until the command prints `gateway: stopped`.

### Triage

*   [P2] docs/agents.md exit-code table: PROPOSE FIX, applied to the checklist. Confirmed: the table in docs/agents.md "Output and exit codes" names only `scope check`, `check` and `status` in row 0, and row 1 says "`error` gives the reason". The docs/agents.md target now adds a row 0 entry for each new command and says in row 1 that for `fix approve` and `fix reverse`, `state` gives the result when `error` is null.
*   [P2] Form check of the `fix_approve` health entries: PROPOSE FIX, applied to the checklist. Confirmed: `Outcome::outputs` in crates/gateway/src/health.rs sends `argument` (string or null) and `reason` (null for a pass, a string for a fail), and the text line prints both. The form check now also requires `argument` a string or null and `reason` a string when `passed` is false, with one bad-form unit test for each.
*   [P2] Writing audit item: PROPOSE FIX, applied to the checklist. The item now names better-writing, no-ai-slop (detect mode, then edit) and humanizer, in that order, each in full on each changed document, each skill's fixes in before the next, with findings or "no finding" per document and skill under "## Writing audit".
*   [P2] docs/designs/seawall.md CUJ 2 and CUJ 4: PROPOSE FIX, applied to the checklist. Confirmed: lines 91 and 103 say `seawall fix plan <finding>`. The design target now adds, in CUJ 2 and CUJ 4, that a finding is given on the command line as its target, check id and argument.
*   [P3] `seawall: ` prefix of the `fix approve` end line: PROPOSE FIX, applied to the checklist. The decision now writes the full lines `seawall: fix approve: plan <id> ended <state>` and `seawall: fix reverse: plan <id> ended <state>`.
*   [P3] `stop` and the per-user connection limit: PROPOSE FIX, applied to the checklist. Confirmed: `MAX_CONNECTIONS_PER_USER` is 4 in crates/gateway/src/main.rs. The docs/agents.md target now says, in the `stop` section, that a `stop` needs a free connection slot of the user, and that the stop is not in force until the command prints `gateway: stopped`.

No finding goes to followups.md: each fix was trivial and is in the checklist.

Final verdict: LGTM
