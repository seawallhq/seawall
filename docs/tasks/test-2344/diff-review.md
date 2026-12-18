# Diff review: TEST-2344

## Round 1

Reviewed head: 0e60c0af1ea52cd5456267378538918a63f9bbe6

[✅ LGTM]

Checked against the checklist, the Macro task and the design sections it names, at head 0e60c0af1ea52cd5456267378538918a63f9bbe6. `cargo test -p gateway -p executor --locked`, `cargo fmt --all --check`, `cargo clippy -p gateway -p executor --all-targets --locked -- -D warnings`, `scripts/check_docs.py` and `scripts/tests/test_packaging.sh` pass locally. The gate matches the gateway's `gate` in crates/gateway/src/main.rs: the same pin, the same exact comparison with `scope::expected_helper_checksum()`, the 10-second connect, the 30-second call and the 64 KiB limit, and `read_failed` keeps the mapping that `inspect` had before. The request order, the word forms, the mode exit mapping and the responses match the design bullet and the unit and integration tests. No new external crate: Cargo.lock only adds the `executor` package, and the pins are the gateway's, which are the newest stable releases today. Every user-facing document that changed has a writing audit row.

[P2] docs/tasks/test-2344/egm_lite_checklist.md, "## Unverified blind spots" (both bullets): two `[⚠️ UNVERIFIED]` tags are still open above the legend. The first bullet already records its evidence: sudoers(5) says that a command with arguments matches only those exact arguments, and `visudo -cf` parsed the rule. Its live check (exit 0 for `inspect helper_checksum` and sudo exit 1 for `inspect pending` as `seawall-write`) is left to the later M2 range task. The second bullet (`RuntimeDirectoryMode=0755` with a 0666 socket) is also left to that range task. Fix: change both to `[⏳ ACK]`, name the M2 range task that runs the empirical check, and add that check to that task in followups.md, so that the tags do not linger into the fix-flow tasks.

[P3] docs/install.md, line 77: "Never install or enable `packaging/seawall-executord.service` before M2. Its program, `seawall-executord`, comes with that milestone." The program now exists in the code, and the comment in packaging/seawall-executord.service now gives the reason as "before milestone M2 ships the fix flow of the gateway: until then nothing calls the executor". Fix: give the same reason in docs/install.md (wait for the fix flow of M2, since nothing calls the executor yet), and add the file to the writing audit.

### Triage

*   [1] [P2] open `[⚠️ UNVERIFIED]` tags: PROPOSE FIX, applied in this round in the records folder. Both bullets of "## Unverified blind spots" in `egm_lite_checklist.md` are now `[⏳ ACK]` and name the M2 range test task, which runs on the range with the fix flow. `followups.md` adds both empirical checks to that task.
*   [2] [P3] docs/install.md line 77 gives the old reason: PROPOSE FIX, deferred to `followups.md`. The fix is outside the records folder, and the round passed, so a change after the reviewed head would need a new round (rule 5).

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: a1b85d6b1984644cc133626b4ed5124281ee3cbb

[✅ LGTM]

Reviewed only the fixes since 0e60c0af1ea52cd5456267378538918a63f9bbe6, at head a1b85d6b1984644cc133626b4ed5124281ee3cbb. The one code-side change is docs/install.md line 77. It now gives the same reason as the comment at the top of packaging/seawall-executord.service: wait until M2 ships the fix flow of the gateway, because nothing calls the executor until then and its arguments can change. It no longer says that the program comes with M2. That fixes code-review finding 1 and the round 1 [P3]. The lines in docs/install.md lines 115 and 118 ("from milestone M2") are still correct. docs/threat-model.md, docs/agents.md and README.md agree with the new sentence. `scripts/check_docs.py` reports 0 problems. The two `[⏳ ACK]` items in "## Unverified blind spots" each name the M2 range test task that runs their deferred check, and followups.md records both checks. So no `[⚠️ UNVERIFIED]` tag is left in the checklist. The writing audit has a row for docs/install.md for all three skills. The follow-up for code-review finding 2 (no `host_key` after a refused sign-in) is recorded in followups.md, and the request still fails closed.

[P3] docs/tasks/test-2344/egm_lite_checklist.md, "## Writing audit", the docs/install.md row: it says "\"Do not\" became \"Never\"", but the sentence at the old head already began with "Never install or enable". Only the unit file's comment says "Do not". The fix rewrote the reason, not the verb. Fix: say that the reason sentence was rewritten and that "Never" was kept.

### Triage

*   [1] [P3] the docs/install.md row of "## Writing audit" says "Do not" became "Never": PROPOSE FIX, applied in this round in the records folder. Evidence: `git show 0e60c0a:docs/install.md` line 77 already begins with "Never install or enable", and only the comment in `packaging/seawall-executord.service` says "Do not". The row now says that the reason sentence was rewritten and that "Never" was kept.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 9fb391b49b476e55ac1ce4fbd022f9a6329416de

[✅ LGTM]

Whole-diff (rebase) round at head 9fb391b49b476e55ac1ce4fbd022f9a6329416de against the new origin/main cb625df (M2-B health checks, TEST-2345, and the M1 documentation drift, TEST-2351). The diff file equals `git diff cb625df HEAD`.

What this round checked:

- Rebase interaction with M2-B: `crates/gateway/src/health.rs`, new on main, uses `crate::read` and `crate::scope`. The task drops `mod read;` and `mod scope;` from `crates/gateway/src/main.rs` and adds `use gateway::read::{self, ReadError};` and `use gateway::scope;` at the crate root (main.rs lines 33-34). Those imports make `crate::read` and `crate::scope` resolve to the library modules, so health.rs builds unchanged. `read::inspect` keeps its signature (`crates/gateway/src/read.rs` 401-421), so `health::ssh_reconnect` keeps its call. `crates/gateway/README.md` and the design's "5. `crates/gateway/`" now list both `src/health.rs` (from main) and `src/lib.rs` (from this task).
- Build and checks at the head: `cargo fmt --all --check` passes. `cargo clippy -p gateway -p executor --all-targets --locked -- -D warnings` reports no issue. `cargo test -p gateway -p executor --locked` passes, including the health tests from main. `scripts/check.sh` ends with `check.sh: PASS 9fb391b49b476e55ac1ce4fbd022f9a6329416de`.
- Gate (`crates/executor/src/main.rs` 417-463): connect and `inspect helper_checksum` run inside one 30-second `CALL_TIMEOUT`, with a 10-second connect, a 64 KiB output limit and the `outcome` mapping of `inspect`. `ReadKeyInvalid` maps to `write_key_invalid`. A failed gate or a checksum mismatch disconnects and runs no mode. The mode runs on the same session with 90 seconds, and the session's inactivity timeout is 90 seconds.
- Mode exit mapping (363-388): 0, 1, 2 and 64 give success, `mode_failed`, `mode_failed_changed` and `helper_refused`. A mode that did not start gives `unreachable`. Any other exit, no exit status, output over the limit or a timeout gives `no_result`. This matches the checklist decision and the design.
- Request checks (171-318): each word form, the word count of each step, and a guard delay that must be a JSON integer from 30 to 3600 (`as_u64` refuses 30.0, "30" and -30). No word can carry a space or a shell character. The refusal order matches the design's "Reasons, in this order".
- Caller check (652-663): the peer uid is compared before a slot is taken, and `not_allowed` is sent before any read. The socket mode is 0666. Bind handles a stale socket and exits 1 for a socket in use.
- Tests: `crates/executor/tests/executor_tests.rs` covers each case that the checklist lists. That includes another user refused with a uid that differs from the test's own, an unknown operation, apply/confirm/reverse with the exact gate and mode commands, both mismatches, gate exit 1, mode exits 1, 2, 64 and no exit status, a missing write key, and a second executor.
- Docs: `docs/agents.md` says that the executor socket is not for agents. The design, the threat model, `helper/install.md`, `helper/README.md`, `helper/sudoers.d/seawall` (one exact `inspect helper_checksum` entry, no wildcard), `packaging/seawall-executord.service`, `scripts/tests/test_packaging.sh`, `docs/dependencies.md`, `crates/README.md` ("five crates", executor row) and `llms.txt` agree with the code. This settles the Known risk on `crates/README.md` and `llms.txt`. The Writing audit has an entry for each changed user-facing document and each of the three skills.
- Versions: `Cargo.lock` adds only the `executor` package. The change adds and updates no external dependency, so rule 20 raises nothing.
- The two [⏳ ACK] items (the sudoers exact-argument match on the range, and systemd's socket access on the range) are deferred to the M2 range test task in followups.md. That is the sanctioned use of the tag.

[P3] `crates/executor/tests/executor_tests.rs` keeps its own test SSH server (`TestHandler`, `SshServer`). Since this rebase, main has a shared one in `crates/gateway/tests/support/ssh_server.rs`. The executor's server takes a different user and gives replies by command, so the copy is defensible. A later task could make the shared server take the user and the per-command replies and include it with `#[path]`. No change is needed in this task.

### Triage

*   [1] [P3] `crates/executor/tests/executor_tests.rs` keeps its own test SSH server instead of the shared one in `crates/gateway/tests/support/ssh_server.rs`: PROPOSE FIX, deferred to followups.md. Evidence: `TestHandler` (line 254) and `SshServer` (line 317) in the executor tests take the user `seawall-write` and give replies by command, which the shared server does not support. Making the shared server take both needs a change to the gateway tests, outside this round (rule 5).

Final verdict: LGTM
