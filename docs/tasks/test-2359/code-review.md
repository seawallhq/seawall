# Code review: TEST-2359

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #47 at head 20ce04695cc82ba23da3c8046e4e3a0eb994370c. Those instructions run every finder angle in one context and start no subagents, so no subagent work was replaced. No local absolute path appeared in the output, so no path was replaced and no backticks were added.

## Output

```json
[
  {
    "file": "crates/helper/src/inspect.rs",
    "line": 165,
    "summary": "With two faults in the Include files, `ssh_password_login` can print a different `cannot` reason from the shell helper's. The `expand` closure passed to `sshd::match_flags` reads every file that a pattern matches before `scan` looks at any of them, and `scan` checks the Include depth only after the read; `ssh_scan` checks the depth first, then reads and scans one file at a time. Fix: make the callback yield one path at a time and check the depth before the read (or accept the difference in the design).",
    "failure_scenario": "`Include /etc/ssh/sshd_config.d/*.conf` matches `a.conf`, which has a line `=x`, and `b.conf`, a link to nothing. The shell scans `a.conf` first and prints `cannot read ssh_password_login: an sshd configuration line has an unexpected form`. The Rust helper fails on reading `b.conf` first and prints `... an sshd configuration file cannot be read`.",
    "severity": "nit"
  },
  {
    "file": "crates/helper/src/fsops.rs",
    "line": 73,
    "summary": "`read_config` reads a whole file into memory with no size cap, where the shell's `awk` streams it. It reads `/etc/ssh/sshd_config`, every file an Include pattern matches, and `/etc/os-release`, as root. Fix: stop reading at a fixed cap (a few MiB) and return a `cannot read` error above it.",
    "failure_scenario": "An Include pattern such as `/var/log/*` or `/proc/*` matches a very large regular file (for example `/proc/kcore`, a regular file with a huge size). The helper allocates without bound, and can be killed by the OOM killer, ending on a signal instead of exit 1 with a reason.",
    "severity": "nit"
  },
  {
    "file": "crates/helper/src/fsops.rs",
    "line": 216,
    "summary": "Glob matching can take exponential time. `matches` tries every split point for each `*`, so a component with k stars costs about O(n^k) on a name of length n. Fix: use the iterative matcher that keeps only the position of the last `*`.",
    "failure_scenario": "`Include /etc/ssh/d/*a*a*a*a*a*a*a*b` against a folder of long names made of `a` characters: `inspect ssh_password_login` appears to hang.",
    "severity": "nit"
  },
  {
    "file": "crates/helper/src/fsops.rs",
    "line": 80,
    "summary": "`helper_checksum` depends on the `openat2` syscall with no fallback, where the shell's `sha256sum` used a plain open. Fix: when `openat2` fails with ENOSYS or EPERM, walk the path with `O_NOFOLLOW` opens of each component and run the same `fstat` check.",
    "failure_scenario": "On a target in a container whose seccomp profile blocks `openat2` (returns ENOSYS or EPERM), `inspect helper_checksum` exits 1 with `sha256sum failed`, and the gateway refuses a target that the shell helper read.",
    "severity": "nit"
  },
  {
    "file": "crates/helper/src/fsops.rs",
    "line": 396,
    "summary": "The unit test `open_no_follow_refuses_a_link_and_a_folder` passes only when the temporary folder's path holds no symlink. It expects `open_no_follow` to open a file under `std::env::temp_dir()`, and `RESOLVE_NO_SYMLINKS` refuses a link anywhere on the path. Fix: canonicalize the scratch folder in `Scratch::new`.",
    "failure_scenario": "`cargo test -p helper` on Linux with `TMPDIR` set to a path through a symlinked folder: `open_no_follow(&target).unwrap()` panics with ELOOP and the test fails.",
    "severity": "nit"
  },
  {
    "file": "crates/helper/src/fsops.rs",
    "line": 2,
    "summary": "The module comment says the system calls go through `rustix`, and the crate README (\"Files are opened through `rustix`\") and the design's code rule say the same, but `plan_dirs` and `expand` list folders with `std::fs::read_dir` (lines 113 and 187) and reads go through `std::fs::File`. Fix: list with `rustix::fs::Dir`, or say in the comment and the README that folder listing and reads use `std`.",
    "failure_scenario": "A reader who audits the design's \"Code rules\" trusts the comment and misses that folder listing goes through `std`, outside the rustix-only rule.",
    "severity": "nit"
  },
  {
    "file": "docs/dependencies.md",
    "line": 20,
    "summary": "The new `rustix` row names the helper's system calls as `openat2`, `fstat`, `lstat` and `stat`, and leaves out `open`, which `read_config` uses through `rustix::fs::open` and which follows links. Fix: add `open` to the row.",
    "failure_scenario": "A reader who audits the helper's syscall surface from docs/dependencies.md does not see the link-following `open` used for sshd_config, its Include files and os-release.",
    "severity": "nit"
  }
]
```

## Triage

1. [nit] `crates/helper/src/inspect.rs:165`, Include files read before the depth check. Follow-up. This is the [P2] entry from spec review round 1 that `followups.md` already holds. The fact's value is the same, and only the `cannot` reason differs when two faults happen at once. The fix changes the `match_flags` callback in `crates/protocol`, so it is not trivial.
2. [nit] `crates/helper/src/fsops.rs:73`, `read_config` has no size cap. Follow-up, added to `followups.md`. Confirmed: `File::from(fd).read_to_end(&mut bytes)` at line 73 has no limit. Include patterns come from root-owned sshd configuration, and `sshd` reads the same files, so nobody can trigger this without root. The cap value and its reason need a design choice, so the fix is not trivial.
3. [nit] `crates/helper/src/fsops.rs:216`, exponential `*` backtracking in `matches`. Follow-up. Diff review round 1 [P3] 2 raised this, and `followups.md` already holds it.
4. [nit] `crates/helper/src/fsops.rs:80`, no fallback when `openat2` is blocked. Contest. docs/designs/check_library.md, "The Rust helper", "Code rules" (line 242), names `openat2` with `RESOLVE_NO_SYMLINKS` as the way the helper opens files. "Files are changed through a no-follow descriptor" (line 324) builds the write side on it too. A fallback through a plain open, or a walk of `O_NOFOLLOW` opens, would add a second open path that the design does not have. The targets are Debian 13 and Ubuntu 24.04, whose kernels have `openat2` (Linux 5.6). The checklist lists this kernel requirement under "Unverified blind-spot risks". A target whose seccomp profile blocks `openat2` fails closed: `helper_checksum` cannot be read and the gateway refuses the target, which is the safe outcome.
5. [nit] `crates/helper/src/fsops.rs:396`, the test fails under a symlinked temporary folder. Fix (trivial): in `Scratch::new`, canonicalize `std::env::temp_dir()` before the join. Confirmed: `Scratch::new` joins onto `std::env::temp_dir()` without resolving it, and `open_no_follow(&target).unwrap()` expects success under that path.
6. [nit] `crates/helper/src/fsops.rs:2`, the module comment and the README say file access goes through `rustix`. Fix (trivial): correct the wording in the module comment of `crates/helper/src/fsops.rs` and in the `crates/helper/README.md` bullet. Opens and `stat` calls go through `rustix`, while folder listing (`std::fs::read_dir`, lines 113 and 187) and reads (`std::fs::File`) use `std`, which the design's "Helper dependencies" decision (check_library.md line 198, `std`, `rustix`, ...) allows. Confirmed in the diff.
7. [nit] `docs/dependencies.md:20`, `open` is missing from the `rustix` row. Fix (trivial): add `open` to the list of system calls in the row. Confirmed: `read_config` calls `rustix::fs::open` at line 70 of `crates/helper/src/fsops.rs`.

Marked to fix: 5, 6, 7. Contested: 4 (nit). Important findings: none.

Blocking issues: none
