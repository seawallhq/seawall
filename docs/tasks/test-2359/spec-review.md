# Spec review: TEST-2359

## Round 1

[P1] Decisions, "inspect.rs", `ssh_password_login`: the checklist reads the configuration files whenever the global `passwordauthentication` is `no`, but `fact_ssh_password_login` (helper/seawall-helper lines 399 to 411) also prints `enabled` before it reads any file when the `sshd -T` triple is `no yes yes` (keyboard-interactive through PAM). The port drops that early return. On a target with `no yes yes` and an unreadable include, a dangling include, an `Include` inside a `Match` block or a bad configuration line, the shell prints `enabled` (exit 0) and the Rust helper exits 1 with a `cannot read` line. The checklist's own rule says a dropped or changed rule is a defect, and no bullet names this change. Fix: say that `password || (kbd_interactive && use_pam)` of `parse::sshd::effective` gives `enabled` with no file read, and only the other triples go on to `match_flags`. Add a fake-host unit test: triple `no yes yes` with a host whose `read_config` fails gives `enabled`.

[P2] Decisions, "inspect.rs", the `expand` closure of `match_flags`: `expand` returns the texts of every file a pattern matches, so the helper reads all matched files before `scan` sees the first one, and it reads the files of depth 17 before `scan` checks the depth. `ssh_scan` checks the depth first, then each file in turn: it checks a file is readable, scans it, and only then moves to the next. With two matches where the first has a bad line and the second cannot be read, the shell gives "an sshd configuration line has an unexpected form" and the Rust helper gives "an sshd configuration file cannot be read". Includes nested 17 deep that end in an unreadable file give "Include lines nest too deep" in the shell and the read error in Rust. Both exit 1, so only the reason differs. Fix: name the difference as an accepted change in the Decisions bullet, or record a follow-up that makes the `crates/protocol` callback lazy, one file at a time with the depth passed in.

[P2] Decisions, "main.rs", a word that is not UTF-8: the checklist says it "is refused (64)" but does not give the reason. The shell's reason depends on where the word is: "unknown mode", "unknown fact", "<fact> takes no argument" or "the ... is not valid". Fix: convert each word with `to_string_lossy` (U+FFFD fails every form and matches no mode or fact name), then call `parse_args`. The checks then run in the shell's order and give its reasons. Add a case for it in `lib.rs` or `refused_input.rs`.

[P2] Tests, `crates/helper/tests/dependencies.rs`: `cargo metadata --format-version 1 --locked` resolves the whole graph for every platform, so it can download the manifests of crates that the build never fetched, such as Windows-only ones. It then fails with no network. The test only needs what `helper` declares. Fix: use `--no-deps`. `packages[].dependencies` of the `helper` package then lists every declared dependency with its `kind` and `target`, and the command needs no download.

[P2] Targets, docs/dependencies.md: the page's opening says that seawall.md "Dependencies" gives the reason for each library. The new `rustix` row has no reason there. Its reason is in check_library.md, "Decisions" ("Helper dependencies") and "Code rules". Fix: change that sentence to point to check_library.md for the helper's libraries, or give the row its reason in the "Need" cell with a link.

[P2] Decisions, "The program table": design "Code rules" lists the programs as "... `dpkg` and `getent`", but the read side runs `dpkg-query`. The checklist adds `dpkg-query` to `Program` but does not change the design's list. Fix: in the same edit of "Code rules" that fixes the off-Linux exit code, add `dpkg-query` to the list.

[P3] Tests, `refused_input.rs`: the metacharacter loop's first line, `refused "$(m apply)" "$ssh_step" p1`, is a mode refusal ("unknown mode") and does not depend on the write modes. Fix: add its 11 variants to the ported cases.

[P3] Decisions, "fsops.rs", `glob`: the shell's `/bin/sh` (dash on both distributions) also accepts backslash escapes and `[[:class:]]` forms in a pattern. Fix: either support them, or name them as forms that match only literally, and test that choice.

[P3] Decisions, "inspect.rs", `account_state` and `pending`: say that a non-zero exit of `getent shadow` gives "cannot read the expiry date", as `account_expiry` does. Say what a failed directory read in `plan_dirs` gives. The shell's glob of an unreadable folder matches nothing, so it skips the folder. Also say that an entry name that is not UTF-8 is skipped, as `valid_plan_id` would refuse it.

### Triage

*   [1] [P1] PROPOSE FIX. Confirmed: `fact_ssh_password_login` in `helper/seawall-helper` returns `enabled` for `'no yes yes'` before `ssh_scan` reads any file, and the checklist only named `password: yes`. The `inspect.rs` bullet now gives `password || (kbd_interactive && use_pam)` as the no-read case, and "Tests" adds the fake-host case of the triple `no yes yes` with a failing `read_config`.
*   [2] [P2] PROPOSE FIX. Confirmed: `scan` in `crates/protocol/src/parse/sshd.rs` calls `expand` for a whole pattern and checks the depth on entry to the next level, after the read. Changing the callback is a change to task 3's parser, outside this task. The `inspect.rs` bullet names the difference as an accepted change (only the reason differs, both exit 1), and the lazy callback is in `followups.md`.
*   [3] [P2] PROPOSE FIX. The `main.rs` bullet now converts each word with `to_string_lossy` before `parse_args`, so the shell's order and reasons hold, with a `lib.rs` test per position.
*   [4] [P2] PROPOSE FIX. `dependencies.rs` runs `cargo metadata` with `--no-deps` and reads `packages[].dependencies` of `helper`.
*   [5] [P2] PROPOSE FIX. Confirmed: the opening of `docs/dependencies.md` points only to seawall.md "Dependencies". The target now changes that sentence to name check_library.md "Decisions" ("Helper dependencies") and "Code rules" for the helper's libraries.
*   [6] [P2] PROPOSE FIX. Confirmed: check_library.md "Code rules" lists `dpkg` and `getent` only. The check_library.md target adds `dpkg-query` to that list in the same edit.
*   [7] [P3] PROPOSE FIX. Trivial: the `refused_input.rs` cases add the loop's first line, `refused "$(m apply)" "$ssh_step" p1`, with its 11 variants.
*   [8] [P3] PROPOSE FIX. The `glob` bullet names backslash escapes and `[[:class:]]` forms as literal-only, pinned by a unit test. Support for both is in `followups.md`.
*   [9] [P3] PROPOSE FIX. Trivial: `account_state` says that a non-zero exit of `getent shadow` gives "cannot read the expiry date", and `pending` says that an unreadable folder gives no names and that an entry that cannot be checked or has a name that is not UTF-8 is skipped, as the shell's `fact_pending` does.

Final verdict: findings 9

## Round 2

[✅ LGTM]

[P2] Decisions, "inspect.rs", `os_release`: the errors of `parse::os_release::parse` already hold the prefix (`ParseError("/etc/os-release: no ID line")` and the other three in `crates/protocol/src/parse/os_release.rs`). The line "whose error gives \"/etc/os-release: <reason>\"" can be read as adding the prefix a second time. Fix: say that the parser's reason is passed through unchanged, as for the other parsers. Add an `inspect.rs` unit test that checks the whole `cannot read os_release: /etc/os-release: no ID line` reason, so a doubled prefix fails.

[P2] Decisions, "inspect.rs", `ssh_password_login`: the checklist names the reason for an unreadable included file but not for `/etc/ssh/sshd_config` itself. The shell's `ssh_scan "$sshd_config" 0` runs the same `[ -f ] && [ -r ]` check on it and gives "an sshd configuration file cannot be read". Fix: state that a `read_config` failure on the main file gives that same reason, and add the case to the fake-host unit tests next to the missing and dangling include.

[P2] Targets, "Writing audit (rule 18)": the plan names the four documents and the "## Writing audit" heading but not the three skills or their order. Fix: name better-writing, no-ai-slop (detect mode first, then edit) and humanizer, run in that order, with each skill's fixes applied before the next skill runs, and one record per document and skill.

[P3] Decisions, `main.rs`: `println!` and `eprintln!` panic when the write fails (Rust ignores SIGPIPE, so a closed stdout gives EPIPE). With `panic = "abort"`, the helper then ends on SIGABRT. When the shell's `printf` fails, `set -e` exits 1. Fix: write with `writeln!` on a locked handle and exit 1 when the write fails.

[P3] Decisions, `fsops.rs`, `glob`: the checklist does not say what an unterminated bracket expression such as `[abc` does. dash matches it literally. Fix: say that it matches literally and add it to the `glob` unit tests.

### Triage

*   [1] [P2] PROPOSE FIX. Confirmed: every `ParseError` of `crates/protocol/src/parse/os_release.rs` starts with "/etc/os-release: ". The `os_release` bullet now passes the parser's reason through unchanged, and "Tests" adds an `inspect.rs` case that checks the reason is exactly `/etc/os-release: no ID line`, so a doubled prefix fails.
*   [2] [P2] PROPOSE FIX. Confirmed: `ssh_scan "$sshd_config" 0` in `helper/seawall-helper` runs the same `[ -f ] && [ -r ]` check (line 320) on the main file. The `ssh_password_login` bullet gives "an sshd configuration file cannot be read" for a `read_config` failure on `/etc/ssh/sshd_config`, and "Tests" adds that fake-host case.
*   [3] [P2] PROPOSE FIX. Trivial: the "Writing audit (rule 18)" target names better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes applied before the next one, one record per document and skill.
*   [4] [P3] PROPOSE FIX. Trivial: the `main.rs` bullet writes with `writeln!` on a locked handle and exits 1 on a failed write, so a closed stdout does not end on SIGABRT under `panic = "abort"`.
*   [5] [P3] PROPOSE FIX. Trivial: the `glob` bullet says an unterminated bracket expression such as `[abc` matches literally, as in dash, and the `glob` unit tests add it.

Final verdict: LGTM
