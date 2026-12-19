# Code review: TEST-2360

Note: the `code-review` skill (level medium, pull request #48) ran forked and returned no text. The output below comes from its instructions run again at level medium on pull request #48 at its head, c9e936ff53beaabf5f6baa27344c0df2c103119b, in this one agent. The only copy of the instructions that could be read was the prompt of the forked run, whose header names the high effort level. Those instructions run their finder angles inline and start no subagents. No local absolute path appeared in the output, so none was replaced and no backticks were added.

```json
[
  {
    "file": "crates/helper/src/write.rs",
    "line": 617,
    "summary": "On a host where /etc/ssh/sshd_config.d (or any folder above it) is a symbolic link and no prior 00-seawall.conf exists, `apply ssh_disable_password_login` exits 2 and leaves `reverse-failed`, though nothing changed; the shell helper succeeds there. The precondition at write.rs:617 checks the folder with `fsops::is_directory`, which follows links, so the saved state and the reverse timer are created, then `fsops::write_replace` (write.rs:327) fails in `open_dir` with RESOLVE_NO_SYMLINKS, and `restore_ssh` fails too because `fsops::remove_file` (write.rs:374) opens the same folder the same way. Every later `reverse` of that plan, the timer's included, also exits 2, and after the task 8 switch a plan that the shell helper applied on such a host cannot be reversed by the Rust helper. Fix: in the precondition, refuse a drop-in folder that the no-follow open cannot reach (an `fsops` helper that tries `open_dir`), quit 1 with \"<drop-in folder> is not a directory\" before the saved state exists, and add a unit test with a linked `sshd_config.d`.",
    "failure_scenario": "/etc/ssh/sshd_config.d -> /etc/ssh/conf.d (symlink), no 00-seawall.conf; `seawall-helper apply ssh_disable_password_login p1 300` → saved state and timer created, write_replace fails with ELOOP, restore_ssh's remove_file fails with ELOOP → exit 2 \"cannot write /etc/ssh/sshd_config.d/00-seawall.conf, and the restore failed: cannot remove /etc/ssh/sshd_config.d/00-seawall.conf. The saved state stays\", reverse-failed left, and the timer's reverse later exits 2 the same way; the target was never changed.",
    "severity": "important"
  }
]
```

## Triage

*   [1] important, crates/helper/src/write.rs:617. Fix (blocking). Confirmed: `fsops::is_directory` (crates/helper/src/fsops.rs:155) uses `stat`, which follows links, while `open_dir` (crates/helper/src/fsops.rs:180) opens with `ResolveFlags::NO_SYMLINKS`, and both `write_replace` and `remove_file` go through `open_dir`. So a linked `sshd_config.d` passes the precondition, and the step and its restore both fail after the saved state and the timer exist, giving exit 2 and `reverse-failed`. The shell's `[ -d ]`, `printf >` and `rm -f` follow the link and succeed. Diff review round 1 raised the same defect as a P2 and sent it to `followups.md`. Under the code review's severity it is a bug that this change adds, so it is fixed in this task, and the follow-up entry is done by that fix.

## Fixes

*   [1] Fixed. `fsops::is_dir_no_follow` opens the folder as `open_dir` does, and the `ssh_disable_password_login` precondition uses it, so a drop-in folder that only a link reaches quits 1 with "<drop-in folder> is not a directory" before the saved state exists. `apply_preconditions` in `crates/helper/src/write.rs` tests a linked `sshd_config.d`.

Blocking issues: none
