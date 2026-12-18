# Diff review: TEST-2337

## Round 1

Reviewed head: b0da1aafd9d3a327c3f2f9efa43f99ba220baa17

[✅ LGTM]

Reviewed head: b0da1aafd9d3a327c3f2f9efa43f99ba220baa17. Checked against the checklist, the task's acceptance criteria, the design sections "Closed lists", "Check files", "The helper" (command forms and parameter rules), "Dependencies" and "4. `crates/checks/`", and AGENTS.md rules 3, 10, 11, 12, 13, 17, 18 and 20. The format rules, the state and plan logic, the address, port, account, package and plan-id forms all match `helper/seawall-helper` (including `LC_ALL=C` for the byte-order sort of `pending`). The Debian comparison follows dpkg's verrevcmp. The four acceptance cases and the other planned refusals are tested by `FormatError` variant, and the one-list tests cover the helper, the design and `crates/gateway/src/read.rs` with rename checks. `cargo test -p checks --locked` (36 passed), clippy with `-D warnings`, `cargo fmt --all --check` and `scripts/check_docs.py` pass, and `scripts/check.sh` on the clean tree ends with `check.sh: PASS b0da1aafd9d3a327c3f2f9efa43f99ba220baa17` with no `-dirty` and no `tool-skips=`. Rule 20: `cargo search` today gives `serde` 1.0.230 and `toml` 1.2.3+spec-1.1.0, and `Cargo.lock` resolves those versions. The writing audit holds an entry for each changed user-facing document and each of the three skills.

[P2] crates/checks/README.md line 9: the two bullets of "## Files" are on one line. The text "`ACCOUNTS`.*   [tests/format_tests.rs](tests/format_tests.rs): ..." gives one list item, and the second bullet marker shows as literal text or is read as emphasis. Fix: put a line break before "*   [tests/format_tests.rs]" so that each file gets its own bullet. This change alters layout only, so the audit entry needs at most a one-line update.

[P3] crates/checks/src/lib.rs line 884 (`valid_debian_version`): the epoch is checked with `e.parse::<u32>()`. That parse accepts a leading `+`, so a fixed version such as `+1:2.0` passes as a Debian version, though `deb-version(7)` defines the epoch as an unsigned integer of digits only. Fix: also require `e.bytes().all(|c| c.is_ascii_digit())`, and add `"+1:1.0"` to the `bad` list of the `debian_version_forms` unit test.

### Triage

*   [1] [P2] PROPOSE FIX (trivial): crates/checks/README.md line 9 holds both bullets of "## Files" on one line, after "`ACCOUNTS`.", so Markdown renders one list item. Fix: put a line break before "*   [tests/format_tests.rs]". Recorded in followups.md, since the round passed and a change outside the records folder needs a new round (rule 5).
*   [2] [P3] PROPOSE FIX (trivial): crates/checks/src/lib.rs line 884 checks the epoch with `e.parse::<u32>()`, which accepts a leading `+`, so `+1:2.0` passes, though deb-version(7) allows digits only. Fix: also require `e.bytes().all(|c| c.is_ascii_digit())` and add `"+1:1.0"` to the `bad` list of `debian_version_forms`. Recorded in followups.md for the same reason.

Final verdict: LGTM
