# Diff review: TEST-2370

## Round 1

Reviewed head: 84e5342a44aff01c2dfae9d18aa64fcc6633940f

[P1] crates/protocol/src/facts.rs lines 97-120 (`valid_approver_keys`): a value that starts with `invalid ` always returns at line 101, so the reason check decides it. `invalid` is a legal key id (`^[a-z0-9][a-z0-9-]{0,31}$`, `valid_key_id`), and `parse/approvers.rs` accepts it. With `invalid` as the first enrolled id, `approver_keys_value` gives `invalid SHA256:<43 chars>` (and more lines when more keys are enrolled). `ValueForm::ApproverKeys` refuses that value, because `SHA256:...` is not in `REASONS`. So the shared form check refuses an output of the shared parser for a valid approvers file. The checklist decision says the form check accepts exactly what the parser produces. Once task 3 wires the fact, the tool would read this as a helper fault for that target. Fix: return `true` on the `invalid ` branch only when the rest is in `REASONS`, and otherwise fall through to the key-line loop. For example: `if value.strip_prefix("invalid ").is_some_and(|r| REASONS.contains(&r)) { return true; }`. A key line always carries a `SHA256:` fingerprint and a reason never does, so the two forms cannot be confused. Add `invalid SHA256:<a>` and `alice <a>\ninvalid <b>` to the good values of `approver_keys_value_form`. Add a `parse_tests.rs` case that enrolls the key id `invalid` and checks `approver_keys_value` against `ValueForm::ApproverKeys`. Rejecting the id `invalid` in `valid_key_id` would also work, but it narrows the design's key id form, so it would need a design change.

[P2] docs/tasks/test-2370/egm_lite_checklist.md line 79: the `[⚠️ UNVERIFIED]` tag on the `sk-ssh-ed25519@openssh.com` layout is still there after exec. The exec evidence cites `PROTOCOL.u2f`, `PROTOCOL.sshsig` and `ssh-ed25519-sk.c` lines, and `check` and `sk_message` in `crates/protocol/src/sshsig.rs` match them (signature first, then SHA-256 of the application, the flags, the big-endian counter and SHA-256 of the `SSHSIG` signed data). Still, no real hardware-key or `sk-dummy` vector exists, and the range test covers only `ssh-ed25519`. The code fails closed (a layout error refuses a real signature and does not accept a forged one), so this does not block. Fix: settle the tag by its lifecycle. Either mark it verified by the cited source lines, or turn it into `[⏳ ACK]` with a named, scheduled empirical test (a real `ed25519-sk` or `sk-dummy` vector, with the task that owns it).

### Triage

*   [P1] `valid_approver_keys` refuses the value of an approvers file whose first key id is `invalid`: PROPOSE FIX, applied. The `invalid ` branch returns `true` only when the rest is in `REASONS`, and otherwise falls through to the key-line loop. A key line always carries a `SHA256:` fingerprint and a reason never does, so the two forms cannot be confused. `approver_keys_value_form` adds `invalid SHA256:<a>` and `alice <a>\ninvalid <b>` to its good values, and `parse_tests.rs` `approvers_key_id_invalid` enrolls the key id `invalid` and checks `approver_keys_value` against `ValueForm::ApproverKeys`. The key id form of the design stays as it is.
*   [P2] The `[⚠️ UNVERIFIED]` tag on the `sk-ssh-ed25519@openssh.com` layout is still there after exec: PROPOSE FIX, applied in this round. No real `ed25519-sk` vector exists, so the source lines alone do not verify it empirically. The checklist entry is now `[⏳ ACK]`: the layout matches the cited lines of `PROTOCOL.u2f`, `PROTOCOL.sshsig` and `ssh-ed25519-sk.c`, the code fails closed, and the scheduled empirical test is a real `ssh-keygen -t ed25519-sk` vector made with OpenSSH's `sk-dummy` provider, recorded in followups.md for the task that owns the range test (CL1 task 6).

Final verdict: findings 2 (P1 1, P2 1)

## Round 2

Reviewed head: f70ba5560c5910e86edac5946afb51f0ec2ffdde

[✅ LGTM]

[P3] crates/protocol/src/sshsig.rs:146-155 (`PublicKey::from_blob`): an `sk-ssh-ed25519@openssh.com` key's application must be valid UTF-8 here, while OpenSSH accepts any non-empty application with no NUL byte. A hardware key made with a non-UTF-8 `-O application=` would then make the approvers file `invalid bad_line`, which fails closed. Fix, if wanted: hold the application as `Vec<u8>` (it is only hashed and written back into the blob), or say in the doc comment that a non-UTF-8 application is refused on purpose.

Checked for this round: `cargo fmt --all --check` and `cargo clippy -p protocol --all-targets --locked -- -D warnings` are clean, and `cargo test -p protocol --locked` passes. `cargo deny check` is ok. `gitleaks dir crates/protocol/tests` finds no leaks. `helper-build --check` reproduces both lines of `helper/SHA256SUMS`. The committed `block.plan.sig` verifies with `ssh-keygen -Y verify -n seawall-plan`, and `ssh-keygen -lf` of the three `.pub` files matches the committed `.fingerprint` files. `ed25519-dalek` 3.0.0 is the newest stable release on crates.io (max_stable_version 3.0.0), and `Cargo.lock` resolves that version. The `[⏳ ACK]` on the `sk` layout has its empirical test scheduled in `docs/tasks/test-2370/followups.md` (CL1 task 6).

### Triage

*   [P3] `PublicKey::from_blob` in `crates/protocol/src/sshsig.rs` refuses an `sk-ssh-ed25519@openssh.com` application that is not valid UTF-8: PROPOSE FIX, deferred to followups.md. Lines 143-151 check OpenSSH's C-string rule (not empty, no NUL byte), then `String::from_utf8(...).ok()?` refuses any other non-UTF-8 application. The approvers file then reads as `invalid bad_line`, which fails closed. The round passed, so the code does not change after the reviewed head (rule 5).

Final verdict: LGTM

## Round 3 (fix-diff)

Reviewed head: 9612a86378338d9d6cfc76ec06a3a4d5a2bd57ec

[✅ LGTM]

[P3] crates/protocol/src/sshsig.rs:141-142 (`PublicKey::from_blob`): the new check refuses 32 bytes that do not decode as a point, but it still accepts a small-order point such as the identity (`0x01` and 31 zero bytes). `verify_strict` refuses every signature under a weak key, so an enrolled small-order key fails in the same way the code-review nit [2] describes: the key is listed in `approver_keys`, and every signature it makes is refused with `signature_invalid`. The comment on line 141 ("A key that is not a point could verify no signature") is also true of these keys. Fix, if wanted: `VerifyingKey::from_bytes(&key).ok().filter(|k| !k.is_weak())?;`, plus one refused key line in `approvers_lines`. The identity-point test in `crates/protocol/tests/sshsig_tests.rs` (around line 472) builds `PublicKey::Ed25519(identity)` directly, not through `from_blob`, so that test would keep working.

[P3] docs/tasks/test-2370/egm_lite_checklist.md, "## Decisions", the plan block bullet: it still says `guard: u64` and "`guard` by `valid_guard_delay`". The "## Code-review fixes" section records the change, so this is only stale text in the records. Fix: change these to `guard: Option<u64>` and "`guard` `-` or by `valid_guard_delay`".

Checked in this round:
- The fixes run in two directions. Parse maps `guard -` to `None`, and `to_bytes` writes `None` as `-`. `guard --` and `guard 0` are refused. `Some(0)`, `Some(29)` and `Some(3601)` are not written, because `to_bytes` parses its own text back. The round trip with `guard -` holds.
- No other crate constructs `PlanBlock` yet. The gateway's `Plan.guard_delay` is `Option<u64>`, so task 4 maps onto it directly.
- The design's plan block (docs/designs/check_library.md lines 281 and 286) matches the code. The `plan_mismatch` row (line 301) still reads correctly with `-`.
- The approvers tests now use real points made with `point(n)`, and a key line whose key is not a point is `bad_line`.
- `cargo test -p protocol --locked` passes. `cargo fmt --all --check` and `cargo clippy -p protocol --all-targets --locked -- -D warnings` are clean.
- No dependency changes, and no user-facing document outside docs/designs/ and docs/tasks/ changes, so neither rule 20 nor the writing audit applies.

### Triage

*   [P3] `PublicKey::from_blob` in `crates/protocol/src/sshsig.rs` accepts a small-order Ed25519 point such as the identity: PROPOSE FIX, deferred to followups.md. Line 141 refuses only bytes that do not decode as a point, and `check` uses `verify_strict` (line 288), which refuses every signature under a weak key. Such an enrolled key is listed in `approver_keys` and every signature it makes is refused with `signature_invalid`, so it fails closed. The round passed, so the code does not change after the reviewed head (rule 5).
*   [P3] The plan block bullet of "## Decisions" in egm_lite_checklist.md still says `guard: u64` and "`guard` by `valid_guard_delay`": PROPOSE FIX, applied in the records. It now says `guard: Option<u64>` and "`guard` `-` or by `valid_guard_delay`", the form that "## Code-review fixes" item [1] records. Only the records folder changes.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: d2e167f72f1473f2a9181a8736d14e6629824731

[✅ LGTM]

Round type: (rebase) round after a clean rebase, reviewed head d2e167f72f1473f2a9181a8736d14e6629824731.

Clean claim checked:
- The same git range-diff --creation-factor=100 1678adac..85879ae0 a9d859c9..d2e167f7, run in the worktree, gives the same output as the round's range-diff file (a trailing newline aside).
- All 10 task commits are paired with "=" (no < or > lines, no changed added or removed lines, no changed file header lines).
- The new head d2e167f equals the reviewed head and the worktree HEAD. The new base a9d859c equals origin/main.
- The last reviewed head 9612a86 is an ancestor of the old head 85879ae. git diff --name-only 9612a86 85879ae lists only docs/tasks/test-2370/ files (code-review.md, diff-review.md, egm_lite_checklist.md, followups.md), so the old head holds no unreviewed code.

What main brought in (1678adac..a9d859c9): crates/gateway/src/health.rs (ssh_reconnect now fails on a previous helper), two sentence edits in docs/designs/check_library.md (the HelperSums return type, the as-root rule of binary.rs), docs/agents.md and the TEST-2368 records. None of these touches crates/protocol, Cargo.lock, helper/SHA256SUMS or the CL1 plan-block and signature sections that this task implements, so the rebase adds no semantic interaction to review.

No findings.

### Triage

No findings to triage: the reviewer confirmed the rebase is clean and every task commit pairs with "=".

Final verdict: LGTM

## Round 5 (rebase)

Reviewed head: 09337a99762f618de6a14a8b1c984e833137feb7

[✅ LGTM]

Rebase round, whole task diff against the new origin/main (dd9b94e) at head 09337a99762f618de6a14a8b1c984e833137feb7.

- The diff file matches `git diff $(git merge-base HEAD origin/main) HEAD` byte for byte. The merge base is origin/main (dd9b94e).
- The new main commit (TEST-2367) touches only runner, skill, AGENTS.md and scripts/check_docs.py files. None of them overlaps the task's files. `scripts/check_docs.py` from the new main passes on the branch: 316 files, 0 problems.
- Code read in full: crates/protocol/src/sshsig.rs, plan_block.rs, parse/approvers.rs, and the facts.rs, lib.rs, Cargo.toml and Cargo.lock changes. Each matches the checklist decisions. `verify` checks in this order: framing (signature_invalid), public key blob against enrolled blobs (key_unknown), then the signature blob, namespace, hash, `verify_strict` and the sk user-presence flag (signature_invalid). The sk message layout follows PROTOCOL.u2f. The base64 decoder is strict. The plan block round trip is enforced by `to_bytes` re-parsing. Guard `-` is `None`. The UTC range is 0 to 253402300799.
- Checks at this head: `cargo fmt --all --check` and `cargo clippy -p protocol --all-targets --locked -- -D warnings` are clean, and `cargo test -p protocol --locked` passes. `helper-build --check` reproduces both lines of helper/SHA256SUMS (HS1).
- Rule 20: `ed25519-dalek` 3.0.0 is the newest stable release on crates.io (max_stable_version 3.0.0). `Cargo.lock` resolves it, and docs/dependencies.md records it.
- DOC1: crates/protocol/README.md, docs/dependencies.md and the docs/designs/check_library.md corrections (`std` feature, guard `-`) agree with the code. The writing audit has entries for both user-facing documents and all three skills.
- The one `[⏳ ACK]` (no real sk-ssh-ed25519 vector) has an empirical test scheduled with an owner (CL1 task 6), recorded in followups.md. That is accepted under the legend.

### Triage

No findings to triage: the reviewer read the whole task diff against the new origin/main (dd9b94e), found no overlap with the TEST-2367 changes, and listed no P0 to P3 finding.

Final verdict: LGTM

## Round 6 (rebase)

Reviewed head: 537044f8311f172481fef7e50bfba1e3490fe3b3

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 13 task commits with no changed added or removed line and no changed file header line.

*   Old base: dd9b94eaf77a551a778c748516b92848cc721516
*   Old head: e63d3172c761ea4c05b15bc048cc650f893b755c
*   New base: eb393c91c677deeef7dfb78841c53e4b9dbf1a71
*   New head: 537044f8311f172481fef7e50bfba1e3490fe3b3
*   Last reviewed head: 09337a99762f618de6a14a8b1c984e833137feb7
*   Range-diff file: rebase-clean-test-2370-round-6.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  9fe92ef =  1:  b8124e8 docs: checklist of TEST-2370, plan block and signature checking
     2:  8ab3d37 =  2:  c117047 docs: spec review round 1 triage of TEST-2370
     3:  dd12539 =  3:  a31f451 docs: spec review round 2 triage of TEST-2370
     4:  62e7e3d =  4:  18095d8 feat: plan block and SSHSIG signature checking in protocol (TEST-2370)
     5:  89ea02c =  5:  899323c fix(protocol): accept the approver key id invalid in the approver_keys form (TEST-2370)
     6:  dade445 =  6:  9403351 docs: diff review round 2 triage of TEST-2370
     7:  a3cccbc =  7:  525def6 docs: code review of TEST-2370
     8:  2bfa972 =  8:  2ee8837 fix(protocol): plan block guard may be -, approver keys must be Ed25519 points (TEST-2370)
     9:  40c402a =  9:  8e41559 docs: diff review round 3 triage of TEST-2370
    10:  3ad7d84 = 10:  7b7445c docs: code review of TEST-2370 has no blocking issues
    11:  cd0038e = 11:  5058855 docs: diff review round 4 (rebase) of TEST-2370 is LGTM
    12:  09337a9 = 12:  b341bad docs: round 3 verdict of TEST-2370 is LGTM under the new verdict rule
    13:  e63d317 = 13:  537044f docs: diff review round 5 (rebase) of TEST-2370 is LGTM
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
