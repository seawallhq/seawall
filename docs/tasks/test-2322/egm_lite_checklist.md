# Checklist: M0-J Gateway: scope file, host-key pin and helper inspect over SSH

Macro task: 01a283af-8095-7c72-b82e-cc3ec289e292
Task id: test-2322
Branch: task/test-2322
Review baseline: 892ff939036a3b1bd22d2d87879a61a2200578aa
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 1: Install and first check", "What the tool places on a target", "The helper", "Closed lists", "Processes on the tool's machine", "Threat model", "Record", "Dependencies" and "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)". [helper/install.md](../../../helper/install.md) sections 5, 6 and "The facts"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (tests use temporary folders and touch no real server or SSH key of the user)

## Goal

Give the gateway the operation `scope_check`. The gateway reads the scope file, connects to each named target over SSH as `seawall-read` with the read key, accepts the target only when its host key equals the pinned key, runs `seawall-helper inspect helper_checksum` and compares the result with the checksum of the helper that ships with the tool. A target that is not in the scope file, or whose host key or helper checksum differs, is refused, and the refusal is a record line. `read.rs` runs `seawall-helper inspect` over SSH for any fact of the closed list, so the check flow of M1 can use it.

## Checked on 2026-12-17

*   M0-I (TEST-2321) and M0-F (TEST-2318) have merged to `main` (commits 892ff93 and 082b878). The branch starts at 892ff93.
*   Newest stable releases on crates.io: `russh` 0.66.2 (Apache-2.0, `rust-version` 1.89), `tokio` 1.54.2, `toml` 1.2.3+spec-1.1.0, `serde` 1.0.230, `sha2` 0.11.3, `rand` 0.10.5. `russh-keys` is no longer a separate crate: `russh::keys` re-exports `ssh-key` 0.7.0.
*   `russh` 0.66.2 needs one crypto back end, `aws-lc-rs` (its default, a C build) or `ring`. The crate uses `default-features = false, features = ["ring", "cipher-aes-gcm"]`. Without `cipher-aes-gcm`, a default feature, the client offers only ChaCha20-Poly1305 (diff review round 1). It keeps the Curve25519 key exchange and the ChaCha20-Poly1305 and AES-GCM ciphers through `ring`, and Ed25519 keys, which OpenSSH on Debian 13 and Ubuntu 24.04 offers.
*   In a scratch copy of the workspace with the new dependencies, `cargo generate-lockfile` with toolchain 1.100.1 locked 146 packages. `cargo deny check` then failed in two ways, and passed ("advisories ok, bans ok, licenses ok, sources ok") with the `deny.toml` change below:
    *   Licenses that the new crates use: `BSD-3-Clause` (`curve25519-dalek`, `ed25519-dalek` and one more), `ISC`, `Apache-2.0 AND ISC` (`ring`) and `Unicode-3.0` (`unicode-ident`).
    *   Duplicate versions that the new crates bring and that the workspace cannot remove: `getrandom` 0.2.17 (`ring`) beside 0.4.4 (`rand`, `russh`), `nix` 0.31.4 (`russh-cryptovec`) beside 0.32.0 (the gateway), and `syn` 2.0.119 (proc macros of `curve25519-dalek`, `delegate`, `enum_dispatch`) beside 3.0.10. On Windows targets, `ring` and `pageant` add `windows-sys` 0.52.0 and more duplicates. The tool runs on Linux only, so `deny.toml` limits the graph to the Linux and macOS targets.
*   A scratch integration test in the gateway crate started a `russh` server on `127.0.0.1` port 0 in a `tokio` current-thread runtime, with an Ed25519 host key from `PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)`. A `russh` client checked the host key in `client::Handler::check_server_key`, signed in as `seawall-read` with `authenticate_publickey` and `PrivateKeyWithHashAlg::new(key, None)`, ran a command with `channel.exec` and read `ChannelMsg::Data` and `ChannelMsg::ExitStatus`. It passed on macOS. `PublicKey::from_openssh` parses a key line, and `PrivateKey::to_openssh` writes a key file that `russh::keys::load_secret_key` reads.
*   On a target, the `authorized_keys` line of `seawall-read` forces `set -f; exec sudo -n /usr/local/sbin/seawall-helper $SSH_ORIGINAL_COMMAND` ([install.md](../../../helper/install.md) section 5). So the gateway sends only the helper's words, such as `inspect helper_checksum`, and never `sudo` or the helper path.
*   Linux check on 2026-12-17: in a `rust:1.100.1` container with the worktree mounted read-only and `CARGO_TARGET_DIR` set to a folder inside the container, `cargo clippy -p gateway --all-targets --locked -- -D warnings` finished with no warning, and `cargo test -p gateway --locked` passed 25 unit tests and 23 integration tests, the SSH cases included.
*   `shasum -a 256 helper/seawall-helper` at the baseline prints `4bbdfbbcc1893d63c31102b7e3146271b3b492d71f30bc0612dad6782990378e`.

## Decisions the design leaves open

*   Arguments: `seawall-gatewayd` gets two more required arguments, `--scope <file>` and `--read-key <file>`. The gateway reads both at each `scope_check` request and not at start, so an edit of the scope file needs no restart and a missing file is a refusal, not a failed start.
*   Scope file: TOML, at most 1 MiB, with a list of `[[target]]` tables and no other key. Each target has `name` (matches `^[a-z0-9][a-z0-9.-]{0,62}$`), `host` (a DNS name or an IP address, at most 253 bytes, no blank or control character), `port` (1 to 65535, default 22) and `host_key` (one OpenSSH public key line of type `ssh-ed25519`, such as `ssh-ed25519 AAAA... web-1`, with or without the comment). The `russh` build of this task negotiates only `ssh-ed25519` host keys, so a `host_key` of another type, such as `ecdsa-sha2-nistp256` or `ssh-rsa`, is a scope file error whose detail names the type. An unknown key, a duplicate name, a bad value or a file over 1 MiB makes the whole file invalid. The serde structs use `deny_unknown_fields`.
*   Host-key pin: the client's `check_server_key` accepts the server only when its public key equals the pinned key, comment left out. On any other key it returns false, so the connection ends before authentication, and the gateway keeps the SHA-256 fingerprint of the offered key for the record.
*   Expected helper checksum: `scope.rs` takes the helper with `include_bytes!("../../../helper/seawall-helper")` and computes its SHA-256 with `sha2` once. The tool and the helper it expects so come from the same commit, and a helper change changes the checksum with no second place to edit.
*   SSH client (`read.rs`): `inspect(target, key, fact) -> Result<String, ReadError>`. It validates the fact and its argument against the closed list with the forms of the helper (an account name matches `^[a-z_][a-z0-9_-]{0,31}$`, a port is a decimal from 1 to 65535 with no leading zero, a package name matches `^[a-z0-9][a-z0-9+.-]+$`, the other facts take no argument) before it connects. It connects with a timeout of 10 seconds, signs in as `seawall-read`, runs `inspect <fact> [<argument>]`, and gives the whole call a timeout of 30 seconds. Exit 0 with one non-empty line on stdout gives the value without its line feed. `pending` is the one fact that can print several lines, and it keeps them. Exit 1 is `cannot_read` with the first line of stderr, exit 64 is `helper_refused`, and any other exit, no exit status or output over 64 KiB is `helper_failed`. A timeout, a refused connection or a failed sign-in is `unreachable` with the error text. A host-key mismatch is its own error with the offered key's fingerprint.
*   Runtime: each `scope_check` builds a `tokio` current-thread runtime in the thread of its connection and runs the SSH calls with `block_on`. The runtime ends with `shutdown_background`, so a DNS lookup still running in a blocking task cannot hold the thread past the 30-second bound. The gateway keeps its thread for each connection, and no runtime lives beyond a request. The SSH calls run with no record lock held.
*   Request: `{"op":"scope_check"}` checks every target in file order, and `{"op":"scope_check","target":"<name>"}` checks one. A `target` that is not a string is `malformed_request`. Targets are checked one after the other.
*   Outcomes and record lines (component `gateway`, action `scope_check`, `inputs` with `caller` and `request` as in M0-I):
    *   Scope file missing, unreadable or invalid: one `refusal` line, `target` null, `outputs` `{"reason":"scope_file_invalid","detail":<text>}`.
    *   A named target that is not in the file: one `refusal` line, `target` the requested name, `outputs` `{"reason":"not_in_scope"}`. No connection is made.
    *   Host key differs: `refusal`, `outputs` `{"reason":"host_key_mismatch","pinned":<SHA-256 fingerprint>,"offered":<SHA-256 fingerprint>}`. No command runs on the target.
    *   Helper checksum differs: `refusal`, `outputs` `{"reason":"helper_checksum_mismatch","expected":<hex>,"installed":<helper output>}`.
    *   Both match: kind `check`, state `clean`, `outputs` `{"host_key":<fingerprint>,"helper_checksum":<hex>}`.
    *   Read key missing, unreadable or invalid (reason `read_key_invalid`, no connection made), `unreachable`, `cannot_read`, `helper_refused` or `helper_failed`: kind `check`, state `check_failed`, `outputs` `{"reason":<that reason>,"detail":<text>}`. The tool cannot tell whether the target is in order, so the line is no refusal.
*   Response: a refusal of the whole request (`scope_file_invalid`, `not_in_scope`) is `{"ok":false,"error":<reason>,"fingerprint":<fp>}`. Otherwise `{"ok":true,"targets":[{"target":<name>,"state":"clean"|"refused"|"check_failed","reason":<reason or null>,"fingerprint":<fp>}...],"fingerprint":<last fp>}`. A scope file with no target gives `targets` `[]`, writes one `check` line with `target` null, state `clean` and `outputs` `{"targets":0}`, so every request still writes at least one line. When a record write fails, the response is `{"ok":false,"error":"record_failed"}` and the remaining targets are not checked.
*   The key material never reaches the record: `inputs` holds the request, and `outputs` hold fingerprints and the helper output only.

## Change targets

- [x] [crates/gateway/Cargo.toml](../../../crates/gateway/Cargo.toml) (modify): add `russh = { version = "0.66.2", default-features = false, features = ["ring", "cipher-aes-gcm"] }`, `tokio = { version = "1.54.2", features = ["rt", "net", "time"] }`, `toml = { version = "1.2.3", default-features = false, features = ["std", "parse", "serde"] }`, `serde = { version = "1.0.230", features = ["derive"] }` and `sha2 = "0.11.3"`. Dev-dependency `rand = "0.10.5"` for the test keys.
- [x] `Cargo.lock` (modify): Cargo adds the new packages. The versions that are already locked do not change.
- [x] [deny.toml](../../../deny.toml) (modify): a `[graph]` `targets` list with `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin`. Allow `BSD-3-Clause`, `ISC` and `Unicode-3.0`. A `[bans]` `skip` list for `getrandom@0.2.17`, `nix@0.31.4` and `syn@2.0.119`, each with a `reason` that names the crate that pulls it.
- [x] `crates/gateway/src/scope.rs` (create): the scope file types and parser, the lookup by name, the host-key comparison and fingerprint, and the expected helper checksum, as the decisions say. Unit tests: a valid file with two targets and the default port, an unknown key, a duplicate name, a bad name, a bad port, a bad `host_key`, a `host_key` of type `ecdsa-sha2-nistp256` (an error that names the type), a file over 1 MiB, an empty file, lookup of a missing name, a pinned key with and without a comment compared with the same key, and the expected checksum is 64 lower-case hex digits.
- [x] `crates/gateway/src/read.rs` (create): `inspect` over SSH with the closed list, the argument forms, the timeouts and the error mapping, as the decisions say. Unit tests: each fact with and without its argument, each argument form at its edges (port `0`, `1`, `65535`, `65536`, `022`, an account name of 32 and 33 characters, a package name with `;`), the command words for each fact, and the mapping of exit 0, 1 and 64, another exit, no exit status, empty stdout and two lines of stdout.
- [x] [crates/gateway/src/main.rs](../../../crates/gateway/src/main.rs) (modify): the two arguments and the usage line, the module doc comment (it no longer says that no operation is built), `mod scope` and `mod read`, and `scope_check` for a caller whose role allows it in place of `not_available`, with the record lines and the response of the decisions. The order of the refusal reasons of M0-I stays. The unit test of the arguments covers the two new ones.
- [x] [crates/gateway/tests/gateway_tests.rs](../../../crates/gateway/tests/gateway_tests.rs) (modify): `start` passes `--scope` and `--read-key` with files in the test folder. A test SSH server, a `russh` server on `127.0.0.1` port 0 in a thread of the test with its own `tokio` runtime and a random Ed25519 host key, accepts only `seawall-read` with the test's read key, answers `inspect helper_checksum` with a checksum that the test sets, and counts connections and commands. The read key is written with mode 0600 to the test folder. Cases:
    *   Not in scope: `scope_check` for a name that the file lacks gets `not_in_scope`, writes a `refusal` line with that target, and the server sees no connection.
    *   Host key differs: the scope file pins another key, the target is `refused` with `host_key_mismatch`, the `refusal` line has both fingerprints, and the server runs no command.
    *   Helper checksum differs: the server answers another checksum, the target is `refused` with `helper_checksum_mismatch`, and the `refusal` line has both values.
    *   Both match: the server answers the checksum of `helper/seawall-helper`, the target is `clean`, the `check` line has state `clean`, and the server saw the command `inspect helper_checksum`.
    *   All targets: a file with a matching target and a target on a closed port gets one result each in file order (`clean`, then `check_failed` with `unreachable`), two record lines, and `evidence::verify_chain` passes.
    *   The helper exits 1: the target is `check_failed` with `cannot_read`.
    *   A missing scope file and an invalid one each get `scope_file_invalid` and a `refusal` line.
    *   With no role, `scope_check` still gets `no_role` and no connection is made.
    *   `{"op":"scope_check","target":5}` gets `malformed_request`, one `refusal` line and no connection.
    *   `--read-key` names a missing file: the target is `check_failed` with `read_key_invalid`, and the server sees no connection.
- [x] [seawall.md](../../designs/seawall.md) "Processes on the tool's machine" (modify, rule 18): the gateway bullet names the scope file and the read key arguments. The Messages bullet gives `scope_check` with and without `target`, its response, its refusal reasons and its record lines, and says that a `scope_check` writes one line for each target. It also says that a missing helper or `sudo` rule on the target makes `sudo -n` exit 1, which the record shows as `cannot_read` with the message from `sudo`.
- [x] [seawall.md](../../designs/seawall.md) "Dependencies" (modify, rule 18, the acceptance criterion for `docs/dependencies.md`): the SSH client row gets `russh` 0.66.2 with `default-features = false` and the feature `ring`, the runtime row `tokio` 1.54.2 with the features `rt`, `net` and `time`, the TOML row checked "Yes" with `toml` 1.2.3 and the features `std`, `parse` and `serde`, the fingerprint row also names the helper checksum, and the JSON row adds `serde` with `derive`. A sentence after the table says that `deny.toml` skips the three duplicate versions and why.
- [x] [seawall.md](../../designs/seawall.md) "5. `crates/gateway/` (M0 skeleton. M1 checks. M2 fixes)" (modify, rule 18): the `scope.rs` and `read.rs` lines say what they hold, and the `gateway_tests.rs` line says that M0 has "target not in scope" and the host-key and checksum cases.
- [x] `.gitleaks.toml` (create) and `.gitleaksignore` (create), from the first `scripts/check.sh` run of the build step, which failed at gitleaks: the default rules without the untracked `target/` folder, whose `.rmeta` files copy the test keys in the docs of `ssh-key`, `russh`, `pkcs8` and `pem-rfc7468`. The ignore file holds the fingerprint of one false finding, the cipher name in line 18 of this checklist in commit bbcef8c, under the rule `generic-api-key`. The line now names the ciphers in other words. [AGENTS.md](../../../AGENTS.md) "Build and test" step 5 names both files (rule 18). Note: the code-review fix replaced `.gitleaksignore` with an `[[allowlists]]` entry in `.gitleaks.toml` that matches the finding by rule, path and text (see "## Code-review fixes").
- [x] Linux check before the diff review: run `cargo clippy -p gateway --all-targets --locked -- -D warnings` and `cargo test -p gateway --locked` in a `rust:1.100.1` Linux container (Docker), with the worktree mounted and `CARGO_TARGET_DIR` outside the worktree. Record the result and the date under "Checked on 2026-12-17" and replace the `[⚠️ UNVERIFIED]` tag below with the checked fact when both pass.
- [x] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p gateway --locked` runs the unit tests of `main.rs`, `scope.rs` and `read.rs` and every case in `gateway_tests.rs`, and all pass on macOS. The SSH cases use only the test server on `127.0.0.1` and keys made in the test folder, never a real server or a key of the user.
*   The same clippy and test commands pass in a `rust:1.100.1` Linux container, which builds `ring` and the Linux path of the gateway. Checked on 2026-12-17, as "Checked on 2026-12-17" records.
*   `[⚠️ UNVERIFIED]` A `russh` client with only the `ring` back end agrees on key exchange, cipher and `ssh-ed25519` host key with OpenSSH on Debian 13 and Ubuntu 24.04. It was tested only against a `russh` server. The range test of a later task checks it against real targets.
*   `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0.
*   `cargo deny check` prints "advisories ok, bans ok, licenses ok, sources ok".
*   `scripts/check_docs.py` passes for the changed Markdown.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   The range test against real Debian 13 and Ubuntu 24.04 machines, and the M1 pass condition "a target with a wrong host key or helper checksum is refused" on the range, need the range and the integration workflow. They come with the task that adds the first range test.
*   The command `seawall scope check` belongs to the `crates/cli` task. This task gives it the gateway operation.
*   `docs/dependencies.md` is a file of its own in the design's "10. `docs/`" list and comes with the task that writes it. This task records the versions in the design's "Dependencies" table, from which that file is written.
*   `packaging/config.toml`, `docs/install.md` and the service unit that pass `--scope` and `--read-key` belong to the packaging task. `seawall init`, which creates the read key, belongs to the CLI task.
*   Running the checks of several targets at once, and a limit on the number of targets, are left out. Targets are checked one after the other.
*   Host-key rotation: a changed host key is refused until the operator edits the pin. There is no trust-on-first-use.
*   `check_flow.rs`, `fix_flow.rs`, `recover.rs`, `health.rs` and the executor are other tasks.

Spec review: required

## Code-review fixes

*   [1] `.gitleaksignore` pinned the cipher-name finding to commit `bbcef8c`, so the gitleaks step fails after a rebase. `.gitleaksignore` is removed. `.gitleaks.toml` now has an `[[allowlists]]` entry for the `generic-api-key` rule that needs both the path `docs/tasks/test-2322/egm_lite_checklist.md` and the text `chacha20-poly1305`. The Cargo build folder entry moved to the same `[[allowlists]]` form. AGENTS.md "Build and test" step 5 says so.
*   Checked with gitleaks 8.30.1: `gitleaks git --log-opts=HEAD` and `gitleaks dir` find no leaks. Without the new entry, `gitleaks git` finds the one cipher-name finding. A made-up `api_key = "..."` line added to the checklist is still found by `gitleaks dir`.

## Handoff

*   Step done: triage of diff review round 3 (fix-diff). Final verdict: LGTM, two P3s (one deferred to followups.md, one fixed in the records).
*   Last reviewed head: 9a18436917a1a9202d3eeb6336b6ec4dc37dca82. Only the records folder changed after it.
*   Next: code-review tail step (add "Blocking issues: none" to code-review.md), then verify.
*   Read: docs/tasks/test-2322/diff-review.md "## Round 3 (fix-diff)", docs/tasks/test-2322/code-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
