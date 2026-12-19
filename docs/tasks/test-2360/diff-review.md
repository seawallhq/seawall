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

## Round 2 (fix-diff)

Reviewed head: 76fed8c864e7218f081159e80a6900eeb2b350b1

[✅ LGTM]

[P3] crates/helper/README.md:24 (with crates/helper/src/write.rs:616-621): the fix adds a second visible difference from the shell helper: `apply ssh_disable_password_login` on a target whose `sshd_config.d` (or a folder above it) is a symbolic link now quits 1 with "<drop-in folder> is not a directory", where the shell's `[ -d ]` passes and the step succeeds. README line 24 says in general that a link on a path is refused, but line 14 names the read side's one such difference (`helper_checksum`) explicitly, and task 8 switches the targets to this binary. Fix: add one sentence to the write-side paragraph of crates/helper/README.md naming this refusal and its exit 1, so the task 8 switch has it on record (and run the writing audit on that sentence).

[P3] docs/tasks/test-2360/followups.md:3 and docs/tasks/test-2360/code-review.md: the code review's finding also named the reverse side: a plan that the shell helper applied on a target with a linked `sshd_config.d`, reversed by the Rust helper after the task 8 switch, still fails in `restore_ssh` (`remove_file` or `restore_copy` through `open_dir`) with exit 2 and `reverse-failed`. The fix covers `apply` only, which is all this task can settle, yet the follow-up is marked done as a whole. Fix: keep a follow-up for task 8 that names this case (for example, the switch drains pending shell-helper plans before it installs the binary, or the range run covers a linked drop-in folder).

Checked, with no further finding:
- `fsops::is_dir_no_follow` (crates/helper/src/fsops.rs:159-163) calls the same `open_dir` (`openat2`, `RDONLY | DIRECTORY | CLOEXEC`, `RESOLVE_NO_SYMLINKS`) that `write_replace`, `remove_file` and `restore_copy` use on the drop-in folder, so the precondition and the later opens agree. The descriptor is dropped at once.
- The precondition sits after the lock, the saved-state and timer checks and before the temporary saved state and `systemd-run`, so a refused folder leaves no saved state, no timer and no marker, with exit 1 and the shell's reason text.
- The new case in `apply_preconditions` (crates/helper/src/write.rs:1559-1569) would fail without the fix and checks exit 1, the reason, no saved state and no drop-in in the real folder. Run here in a `rust:1.100.1` Linux container as uid 1000: `cargo test -p helper --locked --offline --lib write::tests::apply_preconditions` passes.
- No other write-side caller needed the same change: `is_directory` stays for the state folder and the saved state, which the write side creates or opens through `open_dir` with their own failure paths, outside this fix.
- Records: code-review.md, followups.md and the checklist's "Code-review fixes" and "Handoff" match the code. No dependency changes, no user-facing document changes, HS1 has no checksum file to change.

### Triage

Both findings were checked against `crates/helper/README.md` lines 14 and 24, `crates/helper/src/write.rs` lines 366 to 381, `followups.md` and `code-review.md`. Neither is fixed in this round: the round passed, and a change after the reviewed head needs a new round (rule 5). Both go to `followups.md`.

*   [1] [P3] PROPOSE FIX. Confirmed: line 14 of `crates/helper/README.md` names the read side's one difference from the shell helper (`helper_checksum`), while the write-side paragraph says only in general, on line 24, that a link on a path is refused. It does not name the new exit 1 of `apply ssh_disable_password_login` on a linked drop-in folder, where the shell helper succeeds. Fix in a follow-up: add one sentence to the write-side paragraph that names this refusal and its exit 1, and run the writing audit on it.
*   [2] [P3] PROPOSE FIX. Confirmed: `restore_ssh` (`crates/helper/src/write.rs` lines 366 to 381) still reaches the drop-in folder through `restore_copy` or `remove_file`, which open it with `RESOLVE_NO_SYMLINKS`. So a plan that the shell helper applied on a target with a linked `sshd_config.d` fails to reverse in the Rust helper with exit 2 and `reverse-failed`. The fix covers `apply` only, yet the follow-up entry is marked done as a whole. Fix in a follow-up for task 8: name this case, for example by draining pending shell-helper plans before the switch installs the binary, or by covering a linked drop-in folder in the range run.

Final verdict: LGTM
