# Spec review: TEST-2360

## Round 1

[P1] Decisions, "`read_fact`" and "Tests" (unit tests in `write.rs` with the fake target): the fake target does not cover two things the success path touches, so the planned unit tests cannot pass as a normal user on the `ci` runner. (1) `perform_ssh` and `perform_firewall` call `inspect::run`, which is fixed to `RealHost`. A unit test of a successful `ssh_disable_password_login` or `firewall_restrict_port` apply then runs the real `sshd -T`, `ss -Hltn` and `nft list ruleset` of the test host. As a normal user, `nft list ruleset` fails, the fact is empty and the step always fails with "listening <port> cannot be read after the step". That blocks the planned tests of the order "saved state, then `systemd-run`, then the step" and of the firewall rules for ports 1, 22 and 65535 with IPv4 only, IPv6 only and both. (2) The drop-in write does `fchown` root:root, and the restore copy keeps the saved owner. As a normal user on a temporary folder, `fchown` to root gives EPERM, so the ssh apply fails with "cannot write <drop-in>". Fix: make the fact read a method of `Target`. `RealTarget` calls `inspect::run`, and the fake one calls `inspect::run_on` with a fake `Host` or returns a set value. Give `Target` the owner (uid and gid) that the drop-in gets, root:root in `RealTarget` and the test user's own ids in the fake one. Say both in the "`write.rs`" and "`read_fact`" bullets.

[P2] Decisions, "File changes" and "The timer's own run": the plan says every `cat` becomes a read through a descriptor opened with `openat2` and `RESOLVE_NO_SYMLINKS`. `/proc/self` is a symbolic link, so a no-follow open of `/proc/self/cgroup` always fails with ELOOP. The control group check would then never detect the timer's own run, and the port would silently drop one of the two detection rules (only the `MainPID` fallback would be left). If that fallback also misses, the timer's own reverse stops its own service and kills itself before the restore. Fix: name the exception. Read `/proc/self/cgroup` with `std::fs::read` (or `openat2` without `RESOLVE_NO_SYMLINKS`), as the shell's `cat` does. Add a unit test that feeds a cgroup line through the target.

[P2] Decisions, "File changes": the plan says how the drop-in is written on apply (rule 4: `.00-seawall.conf.new` with `O_CREAT | O_EXCL`, then `renameat`). It does not say how `restore_ssh` puts `sshd_conf` back. Today that is `cp -p` onto `00-seawall.conf` and then `cmp -s`. Fix: say that the restore also writes `.00-seawall.conf.new` in the no-follow folder with `O_CREAT | O_EXCL`, sets the saved owner, mode and times on that descriptor, compares the bytes, and then does a `renameat`. Keep the reason "cannot put back <drop-in>" for every failure on that path.

[P2] Decisions: the reviewer list names "Rules of the helper" rule 5 ("busy" when another plan's saved state holds the same object). No decision says what the port does with it. Two `ssh_disable_password_login` plans share the drop-in, and the shell does not refuse the second one. Fix: add a sentence that rule 5 is not added in CL0, because the interface stays unchanged, and that it comes with the step types of CL7. Or name the change if the builder adds it.

[P2] Decisions, "Saved state" and `reverse`: the shell reads `step`, `status`, `expire` and `table` with `$(cat ...)`, which cuts every trailing newline. It splits `step` on blanks, tabs and newlines, then checks that the line reads back the same. Fix: say that the Rust reads cut trailing newlines the way `run::text` does before the comparisons. Add a unit case of a step file that ends in two newlines, which the shell accepts.

[P3] Tests, `tests/common/mod.rs`: a module that two test crates include gives `dead_code` warnings for any item that one of them does not use. That fails `cargo clippy --all-targets -- -D warnings` on Linux, where `binary.rs` is compiled. Fix: have both files use every item, or put `#![allow(dead_code)]` in `common/mod.rs` with a comment that says why.

[P3] Unverified blind-spot risks, third bullet: `cp -p` keeps the access and modification times, not "the access and change times". Fix the wording.

[P3] Targets, `docs/designs/check_library.md`: "Testing" says that `binary.rs` runs "each accepted read-only case". The plan also runs the accepted write cases and checks that their exit is not 64, as the shell test does. Fix: add that to the design edit this task already makes.

### Triage

All findings were checked against `helper/seawall-helper`, `crates/helper/src/inspect.rs`, `crates/helper/src/run.rs` and `docs/designs/check_library.md`, and all are fixed in the checklist. No P2 or P3 finding goes to `followups.md`: each fix is a trivial and clearly right change to the plan.

*   [1] [P1] PROPOSE FIX. Confirmed: `inspect::run` calls `run_on(&RealHost, ...)` (`inspect.rs` line 108), so a unit test would read the real host. Fixed: `read_fact` is a method of `Target` (`RealTarget` calls `inspect::run`, the fake one `inspect::run_on` with a fake `Host` or a set value), and `Target` gives the drop-in owner, root:root in `RealTarget` and the test user's ids in the fake one. Both said in the "`write.rs`" and "`read_fact`" bullets.
*   [2] [P2] PROPOSE FIX. Confirmed: the shell reads `/proc/self/cgroup` with `cat` (line 1508). Fixed: "File changes" names the exception (`std::fs::read`), the read goes through `Target`, and the unit tests feed a cgroup line through the target.
*   [3] [P2] PROPOSE FIX. Confirmed: `restore_ssh` uses `cp -p` and `cmp -s` (lines 1194 to 1199). Fixed: "File changes" gives the restore through `.00-seawall.conf.new` with `O_CREAT | O_EXCL`, the saved owner, mode and times on the descriptor, the byte compare and `renameat`, with `cannot put back <drop-in>` for every failure.
*   [4] [P2] PROPOSE FIX. Fixed: a "Rule 5 (`busy`)" bullet says that rule 5 is not added in CL0, since the interface stays unchanged, and comes with the step types of CL7.
*   [5] [P2] PROPOSE FIX. Confirmed: `$(cat ...)` at lines 1549, 1562, 1573 and 1580, and `run::text` cuts trailing newlines. Fixed: "Saved state" says the reads cut trailing newlines as `run::text` does, and the unit tests add a step file that ends in two newlines.
*   [6] [P3] PROPOSE FIX. Fixed: `tests/common/mod.rs` starts with `#![allow(dead_code)]` and a comment that says why.
*   [7] [P3] PROPOSE FIX. Fixed: "access and modification times".
*   [8] [P3] PROPOSE FIX. Confirmed: "Testing" (line 702) names only the accepted read-only cases. Fixed: the `check_library.md` target adds that `binary.rs` runs each accepted write case and checks that its exit is not 64.

Final verdict: findings 8 (1 P1, 4 P2, 3 P3)

## Round 2

[P1] Targets (documentation, AGENTS.md rule 18 and DOC1): two documents describe `crates/helper` as the port of the read side only, and the checklist leaves both out. `crates/README.md` says "The Rust port of the helper's read side, not yet installed" in its `helper/` row, and `llms.txt` says "the Rust port of the helper's read side, seawall-helper, not yet installed". After this task the crate holds both sides, so both lines are wrong. Rule 18 asks that every document that describes the changed behavior is updated in the same pull request. Fix: add `crates/README.md` (Modify: the `helper/` row says the Rust port of the helper, read and write sides, not yet installed) and `llms.txt` (Modify: the same words) to "Targets". Add `crates/README.md` to the writing audit, because it is a user-facing Markdown file. `llms.txt` is not Markdown, so it needs no audit.

[P2] Targets, `crates/helper/src/fsops.rs` and `crates/helper/README.md`: the module comment of `fsops.rs` says that it is "the file access of the read side: the only place where the helper opens, reads or lists a file", and the README calls it "all file access of the read side". The plan lets `write.rs` hold the no-follow folder open, `mkdirat`, `renameat`, `unlinkat` and the copy, and it plans a `std::fs::read` of `/proc/self/cgroup`. Either choice makes one of these sentences wrong. The `tables.rs` comment "These are the ones that the read side runs" also goes out of date once `SystemdRun`, `Usermod` and `Chage` are added. Fix: decide where the file changes go (preferably `fsops.rs`, so the "only place" rule holds). Then list the `fsops.rs` module comment, its README line and the `Program` comment of `tables.rs` as edits under their targets.

[P3] Decisions, "Programs": "In the write modes, the programs' standard output and standard error go to `/dev/null`" reads as if every program's output is dropped. The write side still has to capture the standard output of `passwd -S`, `getent shadow`, `systemctl show` and `nft list tables`, as the shell's `$(...)` does. Fix: say that standard error always goes to `/dev/null`, and that standard output is captured where the shell reads it with `$(...)` and goes to `/dev/null` everywhere else.

### Triage

All findings were checked against `crates/README.md` line 12, `llms.txt` line 39, `crates/helper/src/fsops.rs` line 1, `crates/helper/README.md` lines 3 and 25, `crates/protocol/src/tables.rs` line 19, `crates/helper/src/run.rs` lines 42 to 53 and `helper/seawall-helper` lines 445, 1116, 1134 and 1148. All are fixed in the checklist. No P2 or P3 finding goes to `followups.md`: each fix is a trivial and clearly right change to the plan.

*   [1] [P1] PROPOSE FIX. Confirmed: both lines say "read side". Fixed: "Targets" adds `crates/README.md` (the `helper/` row) and `llms.txt` (the `crates/helper/README.md` line), and the writing audit adds `crates/README.md`.
*   [2] [P2] PROPOSE FIX. Confirmed: the `fsops.rs` module comment, the README line and the `tables.rs` comment name the read side only. Fixed: "File changes" puts every file change and the read of `/proc/self/cgroup` in `fsops.rs`, and the targets of `fsops.rs`, `crates/helper/README.md` and `tables.rs` list the three comment and README edits.
*   [3] [P3] PROPOSE FIX. Confirmed: the shell captures the output of `passwd -S`, `getent shadow`, `systemctl show` and `nft list tables` with `$(...)`. Fixed: "Programs" says standard error always goes to `/dev/null`, and standard output is captured where the shell reads it and goes to `/dev/null` elsewhere.

Round 2 was the last spec round (rule 14). No P0 or P1 is still open, and the checklist's "## Known risks" section says so.

Final verdict: known risks
