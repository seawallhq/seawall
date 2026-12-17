# Diff review: TEST-2321

## Round 1

Reviewed head: 0a1b999f8cfb728895e4e2b15e0b14e9cbaf4523

[P1] crates/gateway/src/main.rs:476-484 (accept loop) and :366-392 (`serve`): any local user can stop the gateway, the only writer of the record. The socket is mode 0666 (main.rs:449), and each accepted connection gets its own thread through `thread::spawn`, with no limit on the number of connections. `std::thread::spawn` panics when the OS cannot create a thread, and the panic is on the main thread, so the process exits. Keeping threads alive costs the caller nothing. (1) A connection that sends one byte every 59 seconds never reaches the 60-second read timeout. (2) A connection that sends requests and never reads its responses blocks the thread forever in `out.write_all` once the socket buffer is full, because the stream has no write timeout. This is true for a user with no role too, since `no_role` is answered like any other refusal. A user with no role can also exhaust the gateway's file descriptors. `incoming()` then returns EMFILE on every call, and the loop at main.rs:482 spins at full CPU and floods standard error. Fix: start the connection threads with `thread::Builder::new().spawn(...)` and on `Err` log the error and drop the stream instead of panicking. Set a write timeout (for example the same 60 s) next to the read timeout in `serve`. After an accept error, sleep briefly (for example 100 ms) before the next `accept`. A cap on concurrent connections, a counter that refuses or drops connections over a limit, would bound the rest. Add a unit test or an integration test that holds a connection open without reading and checks that a later client still gets an answer.

[P2] crates/gateway/src/main.rs:403-406 (`lock_record`): the gateway now creates the record folder with `fs::create_dir_all` before `Writer::open`. `fs::create_dir_all` does not sync the parent directory. Because the folder already exists when `Writer::open` runs, the `create_dirs` step in crates/evidence/src/writer.rs:203, which syncs the parent of each folder it creates, does nothing. After a power loss on a fresh installation, the entry of the record folder can be missing even though `append` returned `Ok` after it synced the line and the folder itself. That breaks the guarantee of the writer that a line is on disk once `append` returns. This matters from M2 on, when an intent line must be on disk before an action starts. Fix: after `create_dir_all`, sync the parent of the record folder (`File::open(parent)?.sync_all()`), or make the `evidence` crate export a function that creates the folder durably and use it here.

[P3] crates/gateway/src/main.rs:331 (`answer`): `time: now()` is read before the writer lock is taken. Two concurrent requests can therefore write lines whose `time` goes backwards as `seq` goes up. Fix: read the time after the lock is taken, inside the `Ok(mut writer)` arm.

### Triage

*   [1] [P1] PROPOSE FIX: confirmed. `main` started each connection with `thread::spawn`, which panics on the main thread when the OS cannot start a thread, the stream had no write timeout, the number of connections had no limit, and a failed accept looped at once. `crates/gateway/src/main.rs` now sets a 60-second write timeout next to the read timeout in `serve`, serves at most 64 connections at once and closes one over the limit before it reads a request, starts each thread with `thread::Builder::spawn` and closes the connection when that fails, and waits 100 ms after a failed accept. A counted slot that drops with the thread, also in a panic, keeps the count right. The new test `a_peer_that_does_not_read_does_not_stop_others` fills the socket of a peer that never reads and checks that a second client still gets an answer. The checklist "Concurrency" bullet and the Messages bullet of the design say so.
*   [2] [P2] PROPOSE FIX: partly confirmed. The entry of the record folder itself is synced: when the folder exists, `create_dirs` in `crates/evidence/src/writer.rs` syncs its parent. The entries of higher folders that `fs::create_dir_all` creates are not. Trivial and clearly right, so it is fixed in this round and not in `followups.md`: `lock_record` now uses a `create_dirs` helper that syncs the parent of each folder it creates.
*   [3] [P3] PROPOSE FIX: confirmed. Trivial and clearly right, so it is fixed in this round and not in `followups.md`: `answer` sets `time` inside the `Ok(mut writer)` arm, with the writer lock held.

Final verdict: findings 3

## Round 2

Reviewed head: 6d68402821dbc1700f502eb0bd0300c26da12325

[✅ LGTM]

[P2] crates/gateway/src/main.rs lines 35-37, 386-389 and 534-538 (connection cap): the cap of 64 is global, and the socket is mode 0666, so any local user can hold every slot. That includes a user with no role. The read timeout applies to each read, so a peer that sends one byte every 59 seconds keeps its slot forever. A peer that sends nothing can also reconnect at once each time it is closed after 60 seconds. With 64 such connections, every operator and approver connection is dropped before it is read, and the drop writes no record line, so the record does not show the outage either. The "no rate limit" exclusion in the checklist covers record lines from a user with no role. It does not cover lockout of the roles. Fix: read the peer uid in the accept loop, before the cap check, and cap connections for each uid (for example 8), so one user cannot take every slot. Or keep a few slots for callers with a role. Add a test that opens the per-uid limit of idle connections and then expects an answer from a second uid, or at least a unit test of the count for each uid. This can also go to followups.md for the task that adds the rate limit.

[P3] crates/gateway/src/main.rs lines 514-519: `lock_record` and `Writer::open` run before `bind`. So a second gateway started on the socket of a running gateway with another `--record` creates that record folder and its `gateway.lock` (and truncates a torn tail there) before it exits with "socket in use". The test `second_gateway_on_the_same_socket_exits` puts that record in a temporary folder, so it does not see this. The order is what the checklist decides ("opens the record before it binds the socket"), so this is only a note: a connect probe of the socket path before `lock_record` would make the failed start leave nothing behind, and the probe at bind time would still be needed.

Checked and found correct, with no finding:
- Role map (Known risks, spec round 2 finding 1): `APPROVER_ONLY` is `fix_approve`, `fix_reverse` and `resume` (lines 58-59, 119-124). `role_for` makes a member of both groups an approver. `roles_allow_their_operations`, `refusal_reasons_come_in_order` and the integration case `non_approver_approves` test this. The Roles bullet in docs/designs/seawall.md "Processes on the tool's machine" says the same, and the "Threat model" operator row stays true.
- The refusal order in `decide`, framing in `read_line` (a line of exactly 64 KiB, a line over 64 KiB, a last line with no line feed, an empty line), the record line fields, the `fingerprint` in the response, `record_failed` with the connection kept open, the time read with the writer lock held, the record lock taken before `Writer::open`, the stale socket check, socket mode 0666, the write timeout, `thread::Builder` spawn with the slot released on failure, and the pause after a failed accept.
- A parsed request goes into `inputs` as a `serde_json::Value` with `float_roundtrip`, so `verify_chain` rebuilds the same canonical line. A record write that fails on ENOTDIR returns before the write, so the writer does not enter its `failed` state.
- Versions (AGENTS.md rule 20): `nix` 0.32.0 and `serde_json` 1.0.157 are the newest stable releases on crates.io today. The new indirect packages in Cargo.lock come from Cargo's resolution, so the rule does not cover them.
- `cargo fmt --all --check`, `cargo clippy -p gateway --all-targets --locked -- -D warnings` and `cargo test -p gateway --locked` (18 tests) pass on macOS at the reviewed head.
- No `[⚠️ UNVERIFIED]` or `[⏳ ACK]` tag remains above the legend. The design changes match the code.

### Triage

*   [1] [P2] PROPOSE FIX: confirmed. The cap of 64 connections in `main` is global and is checked before the peer user is read, so a local user with no role can hold every slot and lock out the operator and the approver, and the dropped connections write no record line. The round passed, so the fix goes to `followups.md` for the task that adds the rate limit: a cap for each uid, checked in the accept loop, or slots kept for callers with a role, with a test.
*   [2] [P3] PROPOSE FIX: confirmed as a note. `lock_record` and `Writer::open` run before `bind`, as the checklist "Start" bullet decides, so a second gateway with another `--record` leaves a record folder and its `gateway.lock` behind before it exits with "socket in use". The fix, a connect probe of the socket path before `lock_record`, goes to `followups.md`.

Final verdict: LGTM

## Round 3 (fix-diff)

Reviewed head: 435e2ce817fd201473d5266ec867f21674458b30

[✅ LGTM]

Scope: the code-review fixes only, `git diff 6d68402821dbc1700f502eb0bd0300c26da12325` at the reviewed head 435e2ce817fd201473d5266ec867f21674458b30: findings [1] and [2] of docs/tasks/test-2321/code-review.md, in crates/gateway/src/main.rs, crates/gateway/tests/gateway_tests.rs, the Messages bullet of docs/designs/seawall.md, the checklist and followups.md.

Checked and found sound:

*   Finding [1]. The accept loop reads the peer uid (a non-blocking getsockopt) before any limit, and `Slots::take` checks the total cap of 64 and the per-uid cap of 4 under one mutex, so the check and the add do not race. `Slot::drop` gives back both counts, also in a panic, and removes a uid at zero, so the map does not grow. `LineReader` sets the read timeout to the time left before one deadline on every read, the deadline is set again at the top of each loop (after the previous response), and a read past it returns an error that ends `serve`. A line sent one byte at a time therefore holds a slot for at most 60 seconds, and one user can hold at most 4 slots. The unit tests cover both caps, the freed slot and a slow line, and the integration test checks that a fifth connection of one user gets no answer and writes no record line.
*   Finding [2]. A poisoned lock is cleared and its writer dropped, and every failed append drops the writer, so the next request opens the record again with `Writer::open`, which removes a torn tail and reads the chain state from the last two files. The `is_dir` check stops a removed record folder from restarting the chain at seq 1. The two unit tests check the chain (`seq` 2 and `verify_chain` equal to the returned fingerprint) after a poisoned lock and after a failed append with a missing folder.
*   The design's Messages bullet and the checklist's Concurrency decision match the code (64 total, 4 per user, one 60-second deadline for each line, reopen after a failure). The followups.md item is marked closed.

[P3] crates/gateway/src/main.rs:405-419 (`Gateway::append`): while the disk keeps failing, every request drops the writer and the next one runs `Writer::open` again under the writer lock, which reads up to the last two record files (up to 32 MiB) each time. That is only slow while the record is broken. Fix if it matters later: reopen at most once per short interval, for example once a second, and answer `record_failed` without a reopen in between.

[P3] crates/gateway/src/main.rs:405-419: when an append wrote a whole line but its sync and its rollback both failed, the reopen keeps that line (`remove_torn_tail` removes only an unfinished line), so a request that was answered `record_failed` can still have a record line, and the next line chains after it. The chain stays valid and the line records a refusal that did happen, so nothing is lost. Fix if wanted: note this case in the Messages bullet of docs/designs/seawall.md ("record_failed" means the line may or may not be on disk).

### Triage

*   [1] [P3] PROPOSE FIX: confirmed. While the disk keeps failing, each request runs `Writer::open` again under the writer lock, which is slow only while the record is broken. The round passed and the fix changes code, so it goes to `followups.md`: reopen at most once per short interval.
*   [2] [P3] PROPOSE FIX: confirmed. A whole line whose sync and rollback both failed stays in the record after the reopen, so a request answered `record_failed` can still have a record line. The chain stays valid. The note for the Messages bullet of docs/designs/seawall.md goes to `followups.md`.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: e6229108873a7d7b4578e538cbf7771fe92d38b0

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 11 task commits with no changed added or removed line and no changed file header line.

*   Old base: bf7a6c78ee6169fb1bcf8940075f0a6e805c6f48
*   Old head: a7d8219e112958a44ca45f59e0d2ae6c01d34a71
*   New base: caa7475cf66403b8971228fb9ec12feabc73c004
*   New head: e6229108873a7d7b4578e538cbf7771fe92d38b0
*   Last reviewed head: 435e2ce817fd201473d5266ec867f21674458b30
*   Range-diff file: rebase-clean-test-2321-round-4.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  1d14c7f =  1:  e6a594a docs: checklist of TEST-2321
     2:  7c179fa =  2:  8484001 docs: triage spec review round 1 of TEST-2321
     3:  e0ad515 =  3:  b790297 docs: triage spec review round 2 of TEST-2321
     4:  011c3d3 =  4:  7dec0d4 feat: gateway service skeleton of TEST-2321
     5:  0a1b999 =  5:  8075bf7 docs: build of TEST-2321 checked
     6:  6d68402 =  6:  03b0100 fix: diff review round 1 of TEST-2321
     7:  ed9a36e =  7:  2b67607 docs: triage diff review round 2 of TEST-2321
     8:  25b7f33 =  8:  204e208 docs: code review of TEST-2321
     9:  3fd70c9 =  9:  f7819ab docs: coordinator decision on code-review finding 1 of TEST-2321
    10:  435e2ce = 10:  b930d3c fix: code-review findings of TEST-2321
    11:  a7d8219 = 11:  e622910 docs: fix-diff round 3 of TEST-2321
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
