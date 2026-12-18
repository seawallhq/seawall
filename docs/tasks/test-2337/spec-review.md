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
