# Diff review: TEST-2322

## Round 1

Reviewed head: 02e78a3efa426d20253db5600f6ce0372958ed29

[P1] crates/gateway/Cargo.toml:16, docs/designs/seawall.md:377, docs/tasks/test-2322/egm_lite_checklist.md:18: the SSH client build has no AES-GCM cipher, but the design and the checklist say it has. `default-features = false, features = ["ring"]` turns off `cipher-aes-gcm`, which is one of russh 0.66.2's default features. The `ring` feature is only `["dep:ring"]` and does not turn it back on. In russh 0.66.2 `src/negotiation.rs`, `CIPHER_ORDER` lists `AES_256_GCM` only under `#[cfg(feature = "cipher-aes-gcm")]`, and `src/cipher/mod.rs` builds the `gcm` module only with that feature. `cargo tree -p gateway -e features -i russh` shows only `russh feature "ring"`. So this build offers exactly one cipher, `chacha20-poly1305@openssh.com`. A target whose sshd `Ciphers` line leaves out chacha20, which is common in CIS or FIPS hardening that keeps only `aes*-gcm` and `aes*-ctr`, fails key exchange. The gateway then records it as `check_failed`/`unreachable`, even though the design's Dependencies row promises AES-GCM. That row is the source for `docs/dependencies.md` (acceptance criterion), so the recorded fact is wrong (rule 18). Fix: add `"cipher-aes-gcm"` to the russh features in crates/gateway/Cargo.toml. The feature has no dependencies of its own (`cipher-aes-gcm = []`), and with `ring` it uses `ring::aead`, so `Cargo.lock` and `deny.toml` stay as they are. Then confirm with `cargo tree -e features -i russh`. Or, if the build keeps chacha20-poly1305 only, correct the Dependencies row of seawall.md and the "Checked on" bullet of the checklist to say so. The [⚠️ UNVERIFIED] interop item in the Test plan should then name the single cipher as a risk.

[P2] docs/tasks/test-2322/egm_lite_checklist.md:76: the `[⚠️ UNVERIFIED]` tag on interop with OpenSSH stays open in the merged checklist, and the only planned check is a later range test. The cipher gap above shows that the negotiated set needs a fact, not only an assumption. Write down the exact algorithm lists that this build offers (kex `curve25519-sha256` and `curve25519-sha256@libssh.org`, cipher(s), MACs `hmac-sha2-512/256(-etm)`, host key `ssh-ed25519`) next to the tag, so the range-test task can check each one. Follow-up `followups.md` item 1 already covers the container check.

[P3] crates/gateway/tests/gateway_tests.rs:622-625: `closed_port()` binds port 0 and then drops the listener. Another process, or a parallel test's `SshServer`, can take that port before the gateway connects, and then `scope_check_of_all_targets_runs_in_file_order` gets something other than `unreachable`. The race window is small. If it ever shows up, keep the listener alive with a backlog of 0, or point the target at a port that refuses, such as port 1 on `127.0.0.1`, which no test server uses.

[P3] crates/gateway/src/read.rs:204-207: `russh` 0.66.2 sends an empty `host_key_certificates` list by default, so the `PublicKeyOrCertificate::Certificate` arm can never run in this build. It is harmless as a fail-closed branch. A one-line comment saying so would keep a reader from thinking certificates are supported.

Checked and fine: the versions of russh 0.66.2, tokio 1.54.2, toml 1.2.3+spec-1.1.0, serde 1.0.230, sha2 0.11.3 and rand 0.10.5 in Cargo.toml and Cargo.lock are the newest stable releases on crates.io on the head's commit date, 2026-12-17. The russh host-key preference starts with `Ed25519` and sends no certificate types, so a target with both an ECDSA and an Ed25519 host key negotiates the pinned Ed25519 key. The host-key mismatch is detected before sign-in, and no command runs. The record lines carry fingerprints only. The refusal order of M0-I stays the same. The helper's `pending` prints `none` when nothing is pending, so the empty-stdout mapping to `helper_failed` does not hit it. The integration cases of the checklist are all present, and they use temporary folders and keys made for the test.

### Triage

*   [P1] russh build has no AES-GCM cipher: PROPOSE FIX, applied. `crates/gateway/Cargo.toml` adds the feature `cipher-aes-gcm` to `russh`. With `ring` and no `aws-lc-rs`, russh 0.66.2 builds its `gcm` module on `ring::aead` (`src/cipher/mod.rs` line 37). `cargo tree -p gateway -e features -i russh` now shows the features `cipher-aes-gcm` and `ring`. `Cargo.lock` does not change. The Dependencies row of seawall.md and the "Checked on" bullet and change target of the checklist name the feature. `cargo clippy -p gateway` and `cargo test -p gateway` pass (25 and 23 tests).
*   [P2] Write down the negotiated algorithm lists next to the `[⚠️ UNVERIFIED]` tag: PROPOSE FIX, deferred to followups.md for the range-test task.
*   [P3] `closed_port()` race: PROPOSE FIX, deferred to followups.md.
*   [P3] Certificate arm in `read.rs` never runs: PROPOSE FIX, applied. A comment says that the client sends no certificate types and that the arm fails closed.

Final verdict: findings 1 P1, 1 P2, 2 P3

## Round 2

Reviewed head: 2ab464548c52a52f8e7b92a0ef99fa545f1d9de2

[✅ LGTM]

Reviewed head: 2ab464548c52a52f8e7b92a0ef99fa545f1d9de2 (diff against the merge base 892ff939036a3b1bd22d2d87879a61a2200578aa).

What I checked:

*   Acceptance criteria. A target that is not in the scope file is refused as `not_in_scope` with a `refusal` line and no connection (`crates/gateway/src/main.rs` `scope_check`). A host key that differs is refused before sign-in, and the record holds both fingerprints (`crates/gateway/src/read.rs` `Pin::check_server_key` and `call`). A helper checksum that differs is refused, and the record holds the expected and the installed value (`main.rs` `check_targets`). The integration tests cover each case against a `russh` server on `127.0.0.1`, and they check the server's connection and command counts.
*   Rule 20. On crates.io today, the newest stable releases are `russh` 0.66.2, `tokio` 1.54.2, `toml` 1.2.3+spec-1.1.0, `serde` 1.0.230, `sha2` 0.11.3 and `rand` 0.10.5. `Cargo.lock` resolves each crate to that version. No package that the baseline already locked changed version. The "Dependencies" table of `docs/designs/seawall.md` records the versions and features.
*   The ssh-ed25519-only claim. In `russh` 0.66.2, `Preferred::DEFAULT.key` lists only `Ed25519` when `key-ecdsa` and `key-rsa` are off, as they are with `default-features = false`. So the scope file's restriction to `ssh-ed25519` matches what the client negotiates.
*   The error mapping in `read::outcome` follows the checklist decisions (exit 0, 1 and 64, other exits, no exit status, empty output and several lines, with `pending` allowed to print several lines). The fact and argument forms match the regexes in `helper/seawall-helper`.
*   `cargo test -p gateway --locked` (25 unit and 23 integration tests), `cargo fmt --all --check` and `scripts/check_docs.py` pass at the head. I ran them with a target folder outside the worktree.

[P3] `.gitleaksignore` line 3 ignores a finding in commit `bbcef8c`. That commit exists only on the task branch. After a squash merge, `main` never holds it, so the line becomes a dead entry in `main`. Fix: say in its comment that the line only matters before the merge, or drop it in a later cleanup.

[P3] `.gitleaks.toml` line 10 uses the allowlist path pattern `(^|/)target/`. It matches a folder named `target` at any depth, so it would also hide a tracked folder such as `crates/x/src/target/`. Fix: anchor it to the build folder at the root, `^target/`.

[P3] `crates/gateway/src/scope.rs` `parse` records `e.message()` of the TOML error, which leaves out the line and column. An operator who reads a `scope_file_invalid` line cannot see where the file is wrong. Fix: add the line number from `e.span()`.

[P3] `crates/gateway/src/read.rs` `inspect`: a server that sends its exit status but never closes the channel runs into the 30-second call timeout. The call is then recorded as `unreachable` ("no result within 30 seconds"), although sign-in and exec succeeded. `helper_failed` would describe it better. Fix: once the command has started, map the call timeout to `helper_failed`.

### Triage

*   [P3] `.gitleaksignore` line 3 names a commit that only the task branch holds. PROPOSE FIX, deferred to `followups.md`: the round passed, and a change outside the records folder would need a new round (rule 5).
*   [P3] `.gitleaks.toml` allowlist path `(^|/)target/` matches `target` folders at any depth. PROPOSE FIX, deferred to `followups.md`: anchor it as `^target/`.
*   [P3] `scope.rs` `parse` records the TOML error without its line. PROPOSE FIX, deferred to `followups.md`: add the line from `e.span()`.
*   [P3] `read.rs` `inspect` records a call timeout after the command started as `unreachable`. PROPOSE FIX, deferred to `followups.md`: map it to `helper_failed`.

Final verdict: LGTM
