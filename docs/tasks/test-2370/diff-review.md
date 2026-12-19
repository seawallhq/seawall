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
