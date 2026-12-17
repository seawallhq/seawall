# Code review: TEST-2321

> Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #6 at head `ed9a36ec53615c3953d8692a6b6f8d23c8565ad6`. The instructions call for subagents in places; none were started, and every step ran in this one agent. Nits and pre-existing bugs are left out, as the skill does at this level. The output has no local absolute paths, so no path was replaced and no backticks were added.

```json
[
  {
    "file": "crates/gateway/src/main.rs",
    "line": 535,
    "summary": "Any local user can lock operators and approvers out of the gateway. The cap of 64 connections is checked in the accept loop before the peer's user is read, the socket is mode 0666, and READ_TIMEOUT applies to each read, so a connection that sends one byte every 59 seconds keeps its slot forever, and an idle one can reconnect at once after each timeout. Fix: read the peer uid in the accept loop before the cap check and cap connections for each uid, or keep slots for callers with a role, and add an overall deadline for a partial line.",
    "failure_scenario": "A user in neither group opens 64 connections to the socket and sends one byte every 59 s on each. From then on every operator or approver connection is closed before it is read, with no response and no record line, for as long as the attacker keeps going.",
    "severity": "important",
    "category": "security"
  },
  {
    "file": "crates/gateway/src/main.rs",
    "line": 361,
    "summary": "After one append whose rollback fails, the gateway answers `record_failed` to every later request until someone restarts it by hand. `Writer::append` sets its `failed` flag when the rollback fails and from then on refuses every append with \"open the record again\"; a poisoned writer mutex has the same effect (line 363). `answer` only logs the error and keeps the same writer, and the process stays up, so a supervisor sees nothing wrong. Fix: when the writer lock is poisoned or an append fails, exit with code 1 so the supervisor restarts the gateway (`Writer::open` then removes the torn tail), or reopen the writer with `Writer::open` under the lock before the next append.",
    "failure_scenario": "The disk returns EIO or runs out of space during `sync_data`, and the rollback `set_len` plus `sync_all` (or `remove_file` plus the directory sync) also fails, so `failed` is set. After the disk recovers, every request still gets `record_failed` with no fingerprint, and the gateway process keeps running.",
    "severity": "important"
  }
]
```

## Triage

*   [1] [important] [security] crates/gateway/src/main.rs:535, the global connection cap: CONTESTED. Evidence: (a) this change is the M0 skeleton, and `decide` refuses every request of every role (`not_available` at the end of the match in crates/gateway/src/main.rs:284-290), so a lockout of the operator and the approver denies no operation that exists in this version. (b) Diff review round 2 raised the same lockout as a P2, and its fix, a cap for each uid checked in the accept loop or slots kept for callers with a role, with a test, is already in `followups.md` for the task that adds the rate limit, which the checklist's "Pre-review exclusions" assign to a later task. (c) The Messages bullet of docs/designs/seawall.md "Processes on the tool's machine" documents the cap of 64 and the per-read timeout as built. The lockout becomes a real denial of service once operations exist, so the follow-up must land before or with the first task that builds an operation. This is an important finding contested without an `Accepted by:` line, so it needs the coordinator's or the owner's decision (AGENTS.md rule 17).
*   Fixed [1] by the coordinator decision below: the accept loop reads the peer uid before any limit, connections are capped at 64 in total and 4 for each uid, and each request line has one 60-second deadline, in crates/gateway/src/main.rs, with unit tests there and the test `one_user_has_at_most_four_connections` in crates/gateway/tests/gateway_tests.rs. The Messages bullet of docs/designs/seawall.md and the P2 item of `followups.md` are updated.
*   [2] [important] crates/gateway/src/main.rs:361, a failed or poisoned writer is never reopened: FIX. Confirmed: crates/evidence/src/writer.rs:110-113 refuses every append once `failed` is set, with the message "an earlier append could not roll back; open the record again", and crates/gateway/src/main.rs:357-373 keeps the same `Writer` and only logs the error, so the gateway never recovers while it stays up. The fix: on a poisoned lock or an append error that leaves the writer failed, exit with code 1 so the service manager restarts the gateway, or reopen the writer with `Writer::open` under the lock. Add a test. The fix changes code, so it gets the fix-diff round of AGENTS.md rule 16.
*   Fixed [2]: the gateway clears a poisoned writer lock, drops the writer after a failed append and opens the record again with `Writer::open` before the next append, in crates/gateway/src/main.rs, with the unit tests `a_poisoned_writer_lock_opens_the_record_again` and `a_failed_append_drops_the_writer_and_the_next_request_opens_it_again` there. The Messages bullet of docs/designs/seawall.md says so.

Coordinator decision on [1]: FIX, not contested. The contest is sound for the operations of this version, but M0-J adds `scope_check`, the first operation, and the fix is small next to the fix-diff round that [2] already needs. Fix: read the peer uid in the accept loop before any cap; cap open connections for each uid (a small number, such as 4), so that one user cannot take the slots of another; and give a partial line an overall deadline, not only a per-read timeout. Add tests for both. Close the matching item in `followups.md`. Accepted by: coordinator

Blocking issues: none
