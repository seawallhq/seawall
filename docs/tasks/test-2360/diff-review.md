# Diff review: TEST-2360

## Round 1

Reviewed head: c4fd8681e6dadb669841f07fd8b4b696172cd767

[✅ LGTM]

[P2] crates/helper/src/write.rs:615-620 (with crates/helper/src/fsops.rs:186-195 and write.rs:374-375): the ssh_disable_password_login precondition checks the drop-in folder with `fsops::is_directory`, which follows links (stat), but every later change opens that folder with `openat2` and `RESOLVE_NO_SYMLINKS`. When `/etc/ssh/sshd_config.d` is a symbolic link to a folder and holds no prior drop-in, the precondition passes, the saved state and the reverse timer are created, `write_replace` fails ("cannot write ..."), and `restore_ssh` then fails too, because `remove_file` cannot open the folder ("cannot remove ..."). The run exits 2 and leaves `reverse-failed`, so it reports a target that can be changed when nothing changed, and every later reverse of that plan exits 2 the same way. The shell follows the link and succeeds. Refusing the link is the design's choice (rule 4), so the defect is the exit code and the stuck saved state, not the refusal. Fix: in the precondition, also refuse a folder that the no-follow open cannot reach. For example, add `fsops::is_dir_no_follow` (an `open_dir` that succeeds) and quit 1 with "<drop-in folder> is not a directory" before the saved state exists. Add a unit test with a linked `sshd_config.d`.

Checked, with no further finding:
- Port fidelity against `helper/seawall-helper` at fbf551b, lines 1038 to 1609, check by check: `apply` (state folder, lock, saved state and timer checks, the precondition of each step type, the temporary saved state, the guard before the step, the restore paths and their exit 1 and 2 reasons), `write_mode_plan` (the cgroup line, then the MainPID check after the state folder check), `confirm`, `reverse` (step file checks, splitting on blank, tab and newline, the read-back check, the status, expire and table checks, the timer stop always, the service stop only off the timer's run), `account_letter`, `account_expiry`, `timer_loaded`, `stop_unit`, `table_present`, and the save, perform and restore function of each step type, the nft rules text included. Reasons are word for word.
- The argument checks in `crates/helper/src/lib.rs` follow the shell's order and reasons. `check_step` gives the step line that `reverse` compares.
- `tests/common/mod.rs` matches `helper/tests/refused_input.sh` case for case: 341 refused cases, the 11 x 19 metacharacter loop included, and the 14 accepted write cases.
- In a `rust:1.100.1` Linux container as uid 1000, `cargo test -p helper --locked` passes: 58 unit tests (`write.rs` included), `binary.rs` with the accepted write cases, `refused_input.rs` and `dependencies.rs`. `cargo clippy --locked -p helper -p protocol --all-targets -- -D warnings` and `cargo fmt --all --check` are clean there.
- HS1: `helper/SHA256SUMS` does not exist yet, so no checksum file changes. No dependency is added or updated. The `rustix` features stay the same, so rule 20 has nothing to check.
- Documents: `crates/helper/README.md`, `crates/README.md`, `llms.txt`, `docs/dependencies.md` and `docs/designs/check_library.md` ("Code rules", "Testing") match the code. No "no write modes" text is left. The writing audit has a record for each changed Markdown document and each of the three skills.

### Triage

The finding was checked against `crates/helper/src/write.rs` lines 615 to 620 and 368 to 376 and `crates/helper/src/fsops.rs` lines 180 to 188. It is not fixed in this round: the round passed, and a code change after the reviewed head needs a new round (rule 5). It goes to `followups.md`.

*   [1] [P2] PROPOSE FIX. Confirmed: the precondition calls `fsops::is_directory`, which follows links, while `open_dir` opens the folder with `ResolveFlags::NO_SYMLINKS`, so a linked `sshd_config.d` passes the precondition and fails in `write_replace` and `restore_ssh`. Fix in a follow-up: refuse a folder that the no-follow open cannot reach in the precondition, with exit 1 before the saved state exists, and add a unit test with a linked `sshd_config.d`.

Final verdict: LGTM
