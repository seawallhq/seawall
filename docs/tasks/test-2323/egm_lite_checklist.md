# Checklist: M0-K Command line: init, scope check and the evidence commands

Macro task: 01a283af-8132-7222-8d35-1593a3689c9e
Task id: test-2323
Branch: task/test-2323
Review baseline: 3ab0a5f969ea06ecd7f33efba7ad8c6f49034154
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "CUJ 1: Install and first check", "CUJ 6: Verify the record without the tool", "What the tool places on a target", "Processes on the tool's machine" (the gateway, roles, messages and `scope_check` bullets), "Threat model", "Record" (its "Secrets" and "Tamper evidence" items), "Dependencies", "7. `crates/cli/` (M0 to M2)" and "8. `packaging/` (M0)" (the `docs/install.md` layout). [docs/evidence-schema.md](../../evidence-schema.md) "Anchor file". [helper/install.md](../../../helper/install.md) "What you need" and section 5
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test", rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 18 (Documentation is part of the change), rule 20 (Newest versions), "Lessons from earlier repositories" (tests use temporary folders and touch no real server, socket or SSH key of the user)

## Goal

Create the program `seawall` in the crate `crates/cli` with the M0 commands of the design: `init`, `scope check`, `evidence verify`, `evidence export <dir>` and `evidence anchor <file>`. `init` creates the installation identifier and the two SSH key pairs, each private key readable only by its service user. `scope check` asks the gateway for `scope_check`. The three evidence commands read the record folder. Every command accepts `--json` and ends by printing the latest fingerprint.

## Checked on 2026-12-17

*   M0-J (TEST-2322) and M0-E (TEST-2317) have merged to `main` (commits 3ab0a5f and caa7475). The branch starts at 3ab0a5f.
*   Newest stable releases on crates.io: `clap` 4.6.10, `ssh-key` 0.7.0, `rand` 0.10.5, `nix` 0.32.0, `serde_json` 1.0.157. `ssh-key` 0.7.0 and `rand` 0.10.5 are already in `Cargo.lock` (through `russh` and the gateway's tests).
*   In a scratch copy of the workspace, a `crates/cli` with `clap` (feature `derive`), `evidence`, `nix` (features `fs` and `user`), `rand`, `serde_json` (feature `float_roundtrip`) and `ssh-key` (`default-features = false`, features `std` and `ed25519`) built with toolchain 1.100.1. `cargo build` added 14 packages to `Cargo.lock` (`clap` and its parts, `anstream`, `anstyle` and its parts, `colorchoice`, `heck`, `is_terminal_polyfill`, `once_cell_polyfill`, `strsim`, `utf8parse` and `cli`) and changed no locked version. `cargo deny check` printed "advisories ok, bans ok, licenses ok, sources ok" with `deny.toml` unchanged.
*   In the same copy, `PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)` made a key, `to_openssh(LineEnding::LF)` wrote it and `public_key().to_openssh()` gave an `ssh-ed25519 AAAA...` line. A clap parser with `#[arg(long, global = true)] json` accepted `seawall --json scope check web-1`.
*   The gateway answers `scope_check` as "Processes on the tool's machine" says: `{"ok":true,"targets":[...],"fingerprint":...}`, `{"ok":false,"error":<reason>,"fingerprint":...}`, or `{"ok":false,"error":"record_failed"}` with no fingerprint. Its other operations, `evidence_export` included, are refused as `not_available`.
*   `evidence::verify_chain` returns the last fingerprint, or 64 zeros for a folder with no record file, and an I/O error for a missing folder. The listing of record files, `record_files`, is `pub(crate)`.

## Decisions the design leaves open

*   Crate and program: the package is `cli`, its binary `seawall`. It depends on `evidence` and not on `gateway`: it talks to the gateway only through the socket. The parser is `clap` with `derive`, as the design's "Dependencies" table names. `--json` is a global flag, so it goes before or after the command words.
*   Options and defaults, from the layout of "8. `packaging/`": `scope check` takes `--socket <path>` (default `/run/seawall/gateway.sock`). The evidence commands and `init` take `--record <dir>` (default `/var/lib/seawall/record`). `init` also takes `--etc <dir>` (default `/etc/seawall`), `--keys <dir>` (default `/var/lib/seawall/keys`), `--gateway-user <name>` (default `seawall-gw`) and `--executor-user <name>` (default `seawall-exec`). The tests pass these options, so they never touch the real paths.
*   Output: without `--json`, the result goes to standard output in lines, an error goes to standard error as `seawall: <text>`, and the last line of standard output is `fingerprint: <64 hex>`, or `fingerprint: unknown` when the command did not learn it (the gateway is unreachable, answered `record_failed` or gave a bad response, or the record does not verify). With `--json`, standard output is exactly one JSON object on one line, with `ok` (bool), `error` (a reason string or null), `detail` (text or null), the fields of the command, and `fingerprint` (the 64 hex or null). Nothing goes to standard error in JSON mode except a usage error.
*   Exit codes: 0 when the command did what it asked and, for `scope check`, every target is `clean`. 1 for any other result: a refusal, a target that is `refused` or `check_failed`, a broken record, an I/O error. 2 for a usage error (clap's default).
*   The fingerprint of each command:
    *   `scope check`: the `fingerprint` of the gateway's response, the fingerprint of the last line that the request wrote.
    *   `evidence verify`, `evidence anchor`: the result of `verify_chain` on the record folder.
    *   `evidence export`: the result of `verify_chain` on the exported copy.
    *   `init`: the result of `verify_chain` on the record folder. A missing record folder is a record with no line yet and gives 64 zeros. `init` writes no record line: only the gateway writes the record.
*   Reads of a record that the gateway appends to: the gateway writes a whole line with one write and flushes it, but a read can still meet a line that is not finished. So each of `evidence verify`, `evidence anchor`, `evidence export` and the fingerprint of `init` retries once, 100 ms later, when the first check fails, and reports the second result.
*   `init`:
    *   It looks up both service users with `nix::unistd::User::from_name` first. A missing user is an error, and nothing is created.
    *   It refuses with `already_initialised` and the path, changing nothing, when any of `<etc>/installation`, `<keys>/gw`, `<keys>/exec`, `<keys>/read.pub` or `<keys>/write.pub` exists. It never replaces a key.
    *   It creates `<etc>` and `<keys>` when they are missing (mode 0755). It creates `<keys>/gw` (mode 0700, owner the gateway user and its primary group) with the read key `<keys>/gw/read` (mode 0600, same owner), and `<keys>/exec` (mode 0700, owner the executor user) with the write key `<keys>/exec/write` (mode 0600, same owner). The modes are set with `fchmod` after the create, so the umask cannot change them. Files are created with `O_CREAT | O_EXCL` and synced to disk.
    *   Keys are Ed25519 from `PrivateKey::random` with `rand::rng()`, a cryptographic generator seeded from the operating system, written unencrypted in the OpenSSH format, since the services read them with no one present. Their comments are `seawall-read` and `seawall-write`, as [helper/install.md](../../../helper/install.md) section 5 shows. The public key lines go to `<keys>/read.pub` and `<keys>/write.pub` (mode 0644), which the operator copies to the targets.
    *   The installation identifier is a random UUID version 4 in lower case, from 16 bytes of `rand::rng()` with the version and variant bits set. It goes last, as one line, to `<etc>/installation` (mode 0644), so the file marks a finished `init`. The service unit of the packaging task passes it to `seawall-gatewayd --installation`.
    *   When a step fails after something was created, `init` removes what this run created, in reverse order, and reports the error, so a rerun starts clean.
    *   Output: `installation: <id>`, `read key: <line>`, `write key: <line>`, then the fingerprint. JSON: `installation`, `read_key`, `write_key`. Key material other than the public lines is never printed.
    *   When the identifier and the keys were written but the record folder exists and does not verify, `init` keeps what it wrote, prints its output with `fingerprint: unknown` (JSON `fingerprint` null) and exits 0: the installation is done, and `evidence verify` reports the record.
*   `scope check [<name>]`: it connects to the socket, sends `{"op":"scope_check"}` or `{"op":"scope_check","target":"<name>"}` and one line feed, and reads one response line of at most 1 MiB. The write has a timeout of 60 seconds. The read has one of 660 seconds: the design size is 20 targets and the gateway's bound is 30 seconds for each, plus a minute. The CLI does not check the name: the gateway does.
    *   `ok` true: one line for each target, `<name> <state>` and, when there is one, ` <reason>`, then the fingerprint. Exit 0 when every target is `clean` or there is no target, else 1.
    *   `ok` false: `seawall: scope check refused: <error>` and the response's fingerprint, or `unknown` when it has none (`record_failed`). Exit 1.
    *   No connection, a timeout or a closed connection: `gateway_unreachable` with the error text. Both give `fingerprint: unknown` and exit 1, as does `bad_response`.
    *   `bad_response`: a response that is not one JSON object with a bool `ok`. An `ok` true response also needs a `fingerprint` of 64 lower-case hex and a `targets` array whose items are objects with a string `target` and a string `state` (and a string `reason` when there is one). An `ok` false response needs a string `error`. Only an `ok` false response can leave out `fingerprint`, and a `fingerprint` that is there is 64 lower-case hex.
    *   JSON: the gateway's response object with any missing `error`, `detail` and `fingerprint` key added as `null`, and nothing else changed. So `record_failed` prints `{"ok":false,"error":"record_failed","detail":null,"fingerprint":null}`. For a local failure: `{"ok":false,"error":"gateway_unreachable"|"bad_response","detail":<text>,"fingerprint":null}`.
*   `evidence verify`: `verify_chain` on the record folder. A whole chain prints `record: whole` and the last fingerprint, exit 0. Otherwise the error of the crate (`record_io`, `record_malformed` or `record_broken`, with its file and line as the detail) and `fingerprint: unknown`, exit 1. A folder with no record file is whole and gives 64 zeros. A missing folder is `record_io`. Comparing with an anchor stays with `scripts/verify_chain.py --anchor`, which runs off the machine (CUJ 6).
*   `evidence export <dir>`: `<dir>` must not exist: an existing one, empty or not, is refused with `export_exists` and left alone. It creates `<dir>` (mode 0700, as the record can name hosts and accounts), copies each record file from `evidence::record_files` byte for byte, syncs them, and checks the copy with `verify_chain`. When the check fails, it empties `<dir>` and copies once more after 100 ms. When the second check fails too, it removes `<dir>` and reports the error, exit 1. Output: `exported <n> files to <dir>` and the fingerprint of the copy. JSON: `dir`, `files`. It reads the record folder itself. The gateway operation `evidence_export` stays `not_available` in M0.
*   `evidence anchor <file>`: `verify_chain` on the record folder, then the fingerprint and one line feed, the format of [docs/evidence-schema.md](../../evidence-schema.md) "Anchor file", to `<file>.tmp` and a rename over `<file>`. A `<file>.tmp` left by an earlier run that stopped is removed first. The temporary file is created new (mode 0644) and synced, and after the rename the parent folder is synced, so the new anchor survives a power loss. So an old anchor is replaced whole or not at all. A record that does not verify writes nothing, exit 1. Output: `anchor: <file>` and the fingerprint. JSON: `anchor`.
*   `evidence`: `record_files` becomes public, so the CLI lists the record files with the crate's own rule and does not copy it.

## Change targets

- [ ] [Cargo.toml](../../../Cargo.toml) (modify): add `crates/cli` to the workspace members.
- [ ] `Cargo.lock` (modify): Cargo adds the 14 packages of "Checked on 2026-12-17". No locked version changes.
- [ ] `crates/cli/Cargo.toml` (create): package `cli`, version 0.0.0, `publish = false`, the workspace's edition, license and `rust-version`, binary `seawall` at `src/main.rs`. Dependencies: `clap = { version = "4.6.10", features = ["derive"] }`, `evidence = { path = "../evidence" }`, `nix = { version = "0.32.0", features = ["fs", "user"] }`, `rand = "0.10.5"`, `serde_json = { version = "1.0.157", features = ["float_roundtrip"] }` and `ssh-key = { version = "0.7.0", default-features = false, features = ["std", "ed25519"] }`.
- [ ] `crates/cli/src/main.rs` (create): the parser, the five commands, the output and exit codes of the decisions. Unit tests: the parser accepts `--json` before and after the command words of each command and refuses an unknown command and a missing `<dir>` or `<file>`. The UUID has 36 characters, version digit `4` and a variant digit of `8`, `9`, `a` or `b`. The rendering of a `scope_check` response with targets, with no target, with `ok` false and a fingerprint, with `record_failed` and no fingerprint, and a bad response (not JSON, no `ok`, a fingerprint of the wrong form, `ok` true with no `fingerprint`, `ok` true with a `targets` value that is not an array of objects with string `target` and `state`), each with its exit code. The JSON rendering of `record_failed` has `"fingerprint":null` and `"detail":null`, and that of an `ok` true response has `"error":null`.
- [ ] [crates/evidence/src/lib.rs](../../../crates/evidence/src/lib.rs) (modify): `record_files` becomes `pub`, with its doc comment saying that a missing folder is an I/O error and that other names are ignored. No other change.
- [ ] `crates/cli/tests/cli_tests.rs` (create): runs the binary from `CARGO_BIN_EXE_seawall` in a temporary folder of its own. A record is written with `evidence::Writer`. A fake gateway is a `UnixListener` in a thread of the test with a short socket path, which saves the request line and answers a line that the test sets. The test user stands for both service users. Cases:
    *   `init`: creates every file with its mode and owner, a UUID version 4 in `<etc>/installation`, two keys that `ssh_key::PrivateKey::from_openssh` reads as Ed25519 and that differ, and `.pub` files that equal each key's public line with its comment. With no record folder, the last line is `fingerprint:` and 64 zeros. With a record of three lines, it is the record's last fingerprint. With `--json`, the object has `ok` true and the three fields, and holds no private key text.
    *   `init` run twice: the second run exits 1 with `already_initialised`, and every file is byte for byte as before.
    *   `init` with an unknown `--executor-user`: exit 1, and neither `<etc>/installation` nor any key exists.
    *   `init` rollback: an `--etc` folder that the test makes read-only (mode 0500), so that the write of `<etc>/installation` fails after the keys exist. Exit 1, and `<keys>/gw`, `<keys>/exec`, `<keys>/read.pub` and `<keys>/write.pub` are gone. A rerun with a writable `--etc` succeeds. The case is skipped when the test runs as root, where the mode does not stop the write.
    *   `init` with a record folder that does not verify: exit 0, the identifier and the keys exist, and the last line is `fingerprint: unknown` (with `--json`, `"fingerprint":null`).
    *   `scope check`: the request line is `{"op":"scope_check"}`, and with a name `{"op":"scope_check","target":"web-1"}`. All targets `clean` gives exit 0 and the fingerprint of the response. One `refused` target gives exit 1. `ok` false with `not_in_scope` gives exit 1 and the response's fingerprint. `record_failed` gives `fingerprint: unknown`. A socket path with no listener gives `gateway_unreachable`. A response that is not JSON gives `bad_response`. With `--json`, standard output is the response object, and `record_failed` gives `"fingerprint":null`, and an `ok` true response gives `"error":null`.
    *   `evidence verify`: a record of three lines in two files gives exit 0 and the fingerprint that the last `append` returned. A record with an edited line gives exit 1 and `record_broken`. A missing folder gives exit 1 and `record_io`. An empty folder gives 64 zeros.
    *   `evidence export`: the copy has the same files, byte for byte, `verify_chain` of the copy equals the printed fingerprint, and the folder mode is 0700. An existing folder gives `export_exists` and stays as it was. A broken record gives exit 1 and leaves no folder.
    *   `evidence anchor`: the file holds the fingerprint and one line feed, and `python3 scripts/verify_chain.py --anchor <file> <record>` prints `verify_chain: OK`. A second run after one more record line replaces the file with the new fingerprint. A broken record gives exit 1 and leaves an existing anchor file as it was. A leftover `<file>.tmp` from an earlier run does not stop the command, and no `.tmp` file is left after it.
- [ ] [seawall.md](../../designs/seawall.md) "Dependencies" (modify, rule 18): the command-line row checked "Yes" with `clap` 4.6.10 and its feature `derive`. New rows: `ssh-key` 0.7.0 with `default-features = false` and the features `std` and `ed25519` for the keys of `init`, and `rand` 0.10.5 for the keys and the installation identifier. The `nix` row says the CLI uses the features `fs` and `user`.
- [ ] [seawall.md](../../designs/seawall.md) "7. `crates/cli/` (M0 to M2)" (modify, rule 18): the M0 commands with their options, the files that `init` creates, the output and exit codes, and that the evidence commands read the record folder themselves while the gateway's `evidence_export` waits for a later task. A line for `crates/cli/tests/cli_tests.rs`.
- [ ] [seawall.md](../../designs/seawall.md) "Record" (modify, rule 18): the "Tamper evidence" item says that the last line of each command is `fingerprint: <fp>`, or `fingerprint: unknown` when the command did not learn it, and that `--json` gives the key `fingerprint`.
- [ ] [docs/evidence-schema.md](../../evidence-schema.md) "Anchor file" (modify, rule 18): `seawall evidence anchor <file>` writes this format. The words "of a later task" go.
- [ ] [helper/install.md](../../../helper/install.md) "What you need" (modify, rule 18): the two public keys are `/var/lib/seawall/keys/read.pub` and `/var/lib/seawall/keys/write.pub`, which `seawall init` writes and prints.
- [ ] Linux check before the diff review: run `cargo clippy -p cli --all-targets --locked -- -D warnings` and `cargo test -p cli -p evidence --locked` in a `rust:1.100.1` Linux container (Docker), with the worktree mounted and `CARGO_TARGET_DIR` outside the worktree. The container runs as a non-root user, with `--user "$(id -u):$(id -g)"` and a writable `HOME` and `CARGO_HOME`, so that the run checks `fchown` without root. The run counts only when `python3 --version` succeeds in the container, for the anchor test. When the image has no `python3`, install it as root into a derived image first and run the tests in that image as the non-root user. Record the result and the date under "Checked on 2026-12-17" and replace the `[⚠️ UNVERIFIED]` tag below with the checked fact when both pass.
- [ ] Run `scripts/check.sh` on a clean tree before the diff review. Its last line is `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

*   `cargo test -p cli -p evidence --locked` runs the unit tests of `main.rs`, every case of `cli_tests.rs` and the tests of the evidence crate, and all pass on macOS. The tests use only temporary folders, a fake gateway socket in their own folder and keys that they make there, never the real paths, a real gateway or a key of the user.
*   `[⚠️ UNVERIFIED]` On Linux, `fchown` of a new file to the caller's own user and primary group works without root, and the modes and owners that `init` sets read back as the tests expect. The Linux container check of the change targets, run as a non-root user, settles it.
*   `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0.
*   `cargo deny check` prints "advisories ok, bans ok, licenses ok, sources ok".
*   `scripts/check_docs.py` passes for the changed Markdown.
*   The full `scripts/check.sh` ends with a clean PASS with no tool skips.

## Pre-review exclusions

*   `init` as root against the real service users, and the commands of CUJ 1 against a real gateway and real targets, need the packaging and the range. They come with the packaging task and the range tests.
*   The read access of the operators group to `/var/lib/seawall/record/`, which the evidence commands need, and the service unit that passes `<etc>/installation` to the gateway belong to the packaging task (`packaging/`, `docs/install.md`).
*   The gateway operation `evidence_export` stays `not_available`. Its use by the CLI, if a later task wants one, is that task's change.
*   The M1 and M2 commands (`check`, `status`, `fix ...`, `retest`, `stop`, `resume`, `uninstall`) are later tasks.
*   `docs/dependencies.md` comes with the task that writes it. This task records the versions in the design's "Dependencies" table.
*   Key rotation and a `--force` for `init` are left out: `init` never replaces a key.

Spec review: required

## Handoff

*   Step done: triage of spec review round 1 (1 P1, 5 P2, all fixed in this checklist).
*   Head: the commit "docs: triage of spec review round 1 of TEST-2323" on task/test-2323.
*   Next: spec review round 2 of this checklist.
*   Read: docs/tasks/test-2323/egm_lite_checklist.md, docs/tasks/test-2323/spec-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
