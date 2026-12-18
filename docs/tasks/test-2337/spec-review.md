# Spec review: TEST-2337

## Round 1

[P1] Change targets, documentation (AGENTS.md rule 18): the new crate `checks` depends on `serde` and `toml`, but the checklist leaves docs/dependencies.md alone. Its "Libraries" table lists `serde` and `toml` as "Used by" `gateway` only, so this change makes it out of date. The design's "Dependencies" row for JSON also says the `derive` feature of `serde` is "for the scope file", which no longer covers every user. Fix: add a change target for docs/dependencies.md that adds `checks` to the "Used by" cells of `serde` and `toml`, and add that file to the "Writing audit" list, since it is a user-facing document. Optionally, in the same design edit already planned, extend the `serde` row of "Dependencies" with "and the check files". Keep the version cells as they are: `cargo search` today gives `serde` 1.0.230 and `toml` 1.2.3+spec-1.1.0, which match the planned pins and Cargo.lock.

[P2] Check file format, `firewall_restrict_port`: the bullet calls `allowed` "a list of allowed addresses", but the example gives one comma-separated string (`allowed = "10.0.0.0/8,fd00::/8"`). Fix: say that `allowed` is a TOML string in the helper's comma-separated form. Name the refusal for an empty entry, a trailing comma and a blank, and use the same wording in the planned "Check files" text of the design.

[P2] Check file format, `detect.arguments` and `detect.below`: nothing refuses a repeated argument (for example `arguments = ["22", "22"]`). Then two reads, and possibly two plans, point at one port or account. Fix: require distinct arguments, as `health` already does, and add one case to format_tests.rs.

[P3] Change targets, lib.rs: `CheckFile::state(&self, argument: Option<&str>, value: Result<&str, _>)` leaves the error type open. Fix: name it, for example `Result<&str, ()>` or a small `ReadFailed` type, so that the M1 gateway task can call it without changing the API.

[P3] Change targets, format_tests.rs, the one list: helper/seawall-helper has two `case $fact in` blocks, one in `run_fact()` and one in `inspect()`. The arms of `inspect()` group three facts on one line (`ssh_password_login | helper_checksum | pending)`) and end with `*)`. Fix: state that the test splits arms on `|` and drops `*`, or read the `run_fact()` block, which has one fact per arm. That way a reader of the test knows which block it holds equal.

### Triage

*   [1] [P1] PROPOSE FIX: docs/dependencies.md lists `gateway` alone under "Used by" for `serde` (line 14) and `toml` (line 16), and the `serde` row of "Dependencies" in the design says `derive` is "for the scope file". The checklist now has a change target for docs/dependencies.md that adds `checks` to both "Used by" cells and keeps the version cells, and the design change target extends the `serde` row of "Dependencies" with "and the check files". docs/dependencies.md joins the "Writing audit" list.
*   [2] [P2] PROPOSE FIX (trivial): the `firewall_restrict_port` bullet now says that `allowed` is one TOML string in the helper's comma-separated form, and that an empty entry, a trailing comma and a blank are refused. The design change target uses the same wording.
*   [3] [P2] PROPOSE FIX (trivial): `detect.arguments` and the keys of `detect.below` must be distinct (a TOML table already refuses a repeated key, so the new rule matters for `arguments`). format_tests.rs gets a case with `arguments = ["22", "22"]`, and `FormatError` names the refusal under bad argument.
*   [4] [P3] PROPOSE FIX (trivial): `CheckFile::state` now takes `value: Result<&str, ReadFailed>`, where `ReadFailed` is a public unit struct of the crate.
*   [5] [P3] PROPOSE FIX (trivial): the one-list test now reads the `case $fact in` block of `run_fact()`, whose arms hold one fact each in the form `(name)` (helper/seawall-helper lines 901 to 908). The block of `inspect()` groups facts on one arm and the block after `run_fact()` holds only two facts, so the test does not use them.

Final verdict: findings 1 P1, 2 P2, 2 P3

## Round 2

[✅ LGTM]

[P2] Change targets, crates/checks/tests/format_tests.rs, "The one list" (the "Closed lists" part): the parse rule "the first back-quoted word of each entry of the Facts, Step types and Health types bullets" does not work on the Facts bullet as it is written. That bullet has back-quoted words outside the fact entries: `nft list ruleset`, `flags dormant`, `policy drop`, `ct state`, `ip`, `ip6`. It also has sentence breaks inside the parentheses ("`not-installed`. The `dpkg` states ..."). Splitting the bullet on ". " or reading only the words outside the parentheses still picks up extra words, so a set comparison fails on the unchanged design. Fix: state an exact rule that the current text meets. One option: in each bullet, take the back-quoted words that match `^[a-z_]+( <[a-z ]+>)*$` and stand at the start of an entry, where an entry starts at the bullet's bold label or after ". " outside parentheses, and drop the sentence that starts "The firewall part". Simpler: take the back-quoted names that come right before " (" or at an entry start, in the text before "The firewall part". Note the chosen rule in the checklist, and record the rename check of the test plan for this source too.

[P2] Change targets, crates/checks/src/lib.rs, `CheckFile::plan`: the checklist does not say what `plan` returns when the argument is not one of the file's arguments, or when it is `None` for `account_lock` or `firewall_restrict_port`. `state` gives `CheckFailed` for that case. Fix: say that `plan` returns `None` for such an argument too, so that it never builds an `apply` command for an account or port that the file does not list. Add one test for it in format_tests.rs.

[P3] Change targets, `CheckFile::state`: say what `Some(argument)` gives on a fact that takes no argument, and `None` on a fact that needs one. `CheckFailed` matches the rule that a wrong argument is `CheckFailed`.

[P3] Check file format, `detect.finding` for `pending`: `pending` prints one plan id per line, so a finding of several plan ids is a value with newlines. Say whether `finding` for `pending` holds one value (`none` or one plan id) or may hold several sorted lines, and check it in that form.

### Triage

*   [1] [P2] PROPOSE FIX (trivial): the Facts bullet of "Closed lists" (docs/designs/seawall.md line 186) has back-quoted words outside the fact entries (`nft list ruleset`, `flags dormant`, `policy drop`, `ct state`, `ip`, `ip6`) and sentences inside the parentheses, so "the first back-quoted word of each entry" is not exact. The checklist now gives an exact rule that the current text meets: in each of the three bullets, cut the text at "The firewall part", then take each back-quoted text that matches `^[a-z_]+( <[a-z ]+>)*$`, comes right after "** ", ": " or ". ", and is followed by " (", "." or the end of the line, and keep its first word. On lines 186 to 189 that gives the six facts, the three step types and the two health types, and nothing else (`not-installed` and `config-files` after ". " fail the pattern). The test plan records the rename check for the design text too.
*   [2] [P2] PROPOSE FIX (trivial): `CheckFile::plan` now returns `None` for an argument that is not one of the file's arguments, and for `None` on `account_lock` or `firewall_restrict_port`, as `state` gives `CheckFailed`. format_tests.rs gets a case for each.
*   [3] [P3] PROPOSE FIX (trivial): `CheckFile::state` gives `CheckFailed` for `Some(argument)` on a fact that takes no argument and for `None` on a fact that needs one, as for an argument that the file does not list.
*   [4] [P3] PROPOSE FIX (trivial): `detect.finding` for `pending` holds one value, `none` or one plan id. A read value of several lines is valid when each line is a plan id and the lines are sorted and distinct, so it is `Finding` only when it equals `detect.finding` exactly and `Clean` otherwise. Any other multi-line value is `CheckFailed`.

Final verdict: LGTM
