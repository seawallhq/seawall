# Diff review: TEST-2357

## Round 1

Reviewed head: 41eb9354159e015c779c7b36a770c783373dd5ae

[✅ LGTM]

Reviewed head 41eb9354159e015c779c7b36a770c783373dd5ae against the review baseline 4360159b9f17097e985c9d961490e2fc5f36f5fb.

Checked: every parser against the awk program or shell function of `helper/seawall-helper` that it ports, rule by rule (`os_release_awk`, `ssh_scan`/`ssh_include`/`fact_ssh_password_login`, `fact_account_state`/`account_expiry`, `fact_package_version`, `ss_awk`, `nft_awk` with `walk` and `fam_state`). This covered the order of the errors, the Include handling (records in order, an Include before a bad value followed first, depth 16 accepted and 17 refused), the numeric port compare with leading zeros and saturation, the interface-suffix cut, the vmap, family and jump-walk rules, and the dormant tables. HashMap iteration order in `family_state` cannot change the result, because any blocked chain returns `Blocked` whatever the order, as in awk. No divergence found. `cargo test -p protocol`, clippy with `-D warnings`, `cargo fmt --check`, `bash scripts/tests/test_check_gitleaks.sh`, shellcheck, `scripts/check_docs.py`, and `gitleaks dir` on the fixtures plus `gitleaks git` on HEAD all pass. The gitleaks allowlist and AGENTS.md step 5 match "Interfaces", "Gitleaks". The writing audit records all three skills for both changed user-facing documents. No dependency changes, and the temporary workflow is gone from the tree.

[P2] docs/tasks/test-2357/egm_lite_checklist.md, "Decisions", the "Fixture capture" bullet: it still carries the [⏳ ACK] tag, but "## Fixture capture" records the empirical test as done (all 56 blocks matched their base64 copies). Fix: mark the assumption as verified and point to the run under "## Fixture capture", or drop the tag.

[P2] crates/protocol/tests/fixtures/ss/*.ss and crates/protocol/tests/parse_tests.rs (`fixtures_hold_no_secret_in_any_output`): design "Rules of the helper" rule 3 says "Fixture tests hold secrets in every parsed file". The checklist exempts `ss` because `ss -Hltn` prints no secret field. But `ss_awk` and `listening` ignore fields after the fifth, so a sixth field `seawall-fixture-secret-<n>` on one line of each `ss` fixture would cost nothing and would cover the rule there too. Only `dpkg_status` needs the exemption, because there `NF != 2` refuses an extra field. Fix: add the token as an extra field in each `ss` fixture, and narrow the exemption in the test and in the checklist to `dpkg_status`.

[P3] crates/protocol/src/parse/nft.rs, `Ruleset::walk`: a fan-out of jumps at each of the 16 levels makes the walk exponential (for example, 10 jumps per chain). This is a faithful port of `nft_awk`'s `walk`, and only root can write the ruleset, so nothing changes now. Consider memoising per (chain, saddr, depth) when task 5 or CL3 touches the module.

### Triage

1.  [P2] Checklist, "Decisions", "Fixture capture" still tagged `[⏳ ACK]`: PROPOSE FIX. Confirmed: "## Fixture capture" records that all 56 blocks matched their base64 copies. Applied in this round, in the records folder: the tag is replaced with "Verified" and a pointer to "## Fixture capture".
2.  [P2] `ss` fixtures carry no `seawall-fixture-secret-<n>` token: PROPOSE FIX. Confirmed: `ss::listening` refuses only a line with fewer than 5 fields (`crates/protocol/src/parse/ss.rs` line 41), as `ss_awk` does (`NF < 5`), so an extra sixth field is ignored, while `fact_package_version` refuses `NF != 2`. The fix changes fixtures and `parse_tests.rs`, outside the records folder, so it needs a new round (rule 5). Written to `followups.md`.
3.  [P3] `Ruleset::walk` in `crates/protocol/src/parse/nft.rs` is exponential in the jump fan-out: PROPOSE FIX. A faithful port of `nft_awk`'s `walk`, and only root can write the ruleset. Written to `followups.md` for task 5 or CL3.

Final verdict: LGTM

## Round 2 (fix-diff)

Reviewed head: 8940e295c9171f0dfd7a8ee068e37db0c3d2d573

[✅ LGTM]

Scope: the fixes since 41eb9354159e015c779c7b36a770c783373dd5ae (.gitleaks.toml, AGENTS.md step 5, scripts/tests/test_check_gitleaks.sh, the checklist, code-review.md, followups.md), reviewed at head 8940e295c9171f0dfd7a8ee068e37db0c3d2d573.

Checked: `scripts/tests/test_check_gitleaks.sh` passes at the head. `gitleaks git --log-opts=HEAD` and `gitleaks dir` (8.30.1) report no leak at the head. In a temporary repository with the fixed `.gitleaks.toml`, the case-6 line under `crates/protocol/tests/fixtures/` is reported with secret `admin:RealPassw0rdQ7`, and the case-4 line `curl -u admin:seawall-fixture-secret-1 ...` stays hidden. So code-review finding 1 is fixed. The new allowlist for `docs/tasks/test-2357/code-review.md` is narrow: one rule (`curl-auth-user`), one path, and an anchored regex on the captured secret (the default target) for the two made-up values. The design ("CL0 Rust helper", "Interfaces", "Gitleaks") does not name `regexTarget`, so dropping it does not drift from the design. The follow-ups for findings 2 and 3 are recorded in followups.md with concrete fixes.

[P2] docs/tasks/test-2357/egm_lite_checklist.md line 37 (the "Gitleaks" item): it still says the test "adds three cases" and that AGENTS.md step 5 is changed "with the new three named". The fix adds case 6, so there are now four new cases, and AGENTS.md step 5 names four. Fix: write "adds four cases", describe case 6 next to cases 3 to 5 in that item, and write "with the new four named".

[P3] scripts/tests/test_check_gitleaks.sh lines 141-150: case 6 comes before case 5, and the case 5 comment ("so the allowlist is what hides case 4") reads as the next step after case 4. Fix: move case 6 after case 5.

### Triage

1.  [P2] Checklist, "Decisions", "Gitleaks" still says "adds three cases" and "with the new three named": PROPOSE FIX. Confirmed: `scripts/tests/test_check_gitleaks.sh` has cases 3 to 6, and the item describes cases 3 to 5 only. Applied in this round, in the records folder: the item says "adds four cases", describes case 6 after case 5, and says "with the new four named".
2.  [P3] `scripts/tests/test_check_gitleaks.sh`: case 6 comes before case 5: PROPOSE FIX. Confirmed: case 6 is at lines 141-150 and case 5 follows it. The fix changes a file outside the records folder, so it needs a new round (rule 5). Written to `followups.md`.

Final verdict: LGTM

## Round 3 (decision)

Reviewed head: aeaab6824b18f8fcddb078bf085e7b3cc2bf0378

[✅ LGTM]

Scope: the fixes since 8940e295c9171f0dfd7a8ee068e37db0c3d2d573, reviewed at head aeaab6824b18f8fcddb078bf085e7b3cc2bf0378: the `.gitleaks.toml` change of 6ab9f3b and the "Coordinator decisions" entry in the checklist (records-folder changes read for context only).

Checked: the allowlist keeps its shape. It still has one rule (`targetRules = ["curl-auth-user"]`), `condition = "AND"`, the same anchored regex on the captured secret for the two made-up values, and no `regexTarget`. The path regex grows only from `code-review\.md$` to `(code|diff)-review\.md$` under `docs/tasks/test-2357/`, still anchored at the end. At the head, `scripts/tests/test_check_gitleaks.sh` passes, and `gitleaks git --log-opts=HEAD` and `gitleaks dir` (8.30.1) report no leak. I copied the head's `.gitleaks.toml` into a temporary repository and committed `curl-auth-user` lines. Gitleaks hid the two allowed values in `docs/tasks/test-2357/diff-review.md` and `code-review.md`. It reported a different password in `diff-review.md`, the allowed password with one extra character in `diff-review.md` (so the regex is anchored), and an allowed value in `docs/tasks/test-2357/spec-review.md`, `diff-review2.md`, `x-diff-review.md`, `egm_lite_checklist.md` and `docs/tasks/test-9999/diff-review.md`. So the allowlist is as narrow as before, and gitleaks still reports a real secret elsewhere. The decision entry names the commit, the reviewed head of round 2, the values and the path. It has an "Accepted by: coordinator" line and asks for this decision round.

[P3] docs/tasks/test-2357/egm_lite_checklist.md line 122 (Coordinator decisions): it says that round 2 "quotes them", meaning both values. Line 118 of the same checklist is right: in `diff-review.md`, only `admin:seawall-fixture-secret-1` is in a `curl -u` form that `curl-auth-user` flags, and `admin:RealPassw0rdQ7` appears only as a quoted secret. Fix: write "because round 2 quotes `admin:seawall-fixture-secret-1`". The allowlist can keep both values for both files, because the regex still names exactly two values.

### Triage

1.  [P3] Checklist, "Coordinator decisions", says that round 2 "quotes them", meaning both made-up values: PROPOSE FIX. Confirmed: line 118 of the checklist is right, and only `admin:seawall-fixture-secret-1` is in the `curl -u` form that `curl-auth-user` flags. The entry is the coordinator's record, so the builder leaves its text as it is. Written to `followups.md`.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: 2e01794539b840a49048cb01310085e6cbe03185

[✅ LGTM]

Whole-diff (rebase) round at 2e01794539b840a49048cb01310085e6cbe03185 against the new origin/main 4b9e8e936f1e9a04fd87a6a0c8b6a433e6887ef2 (M3-D, TEST-2358). The diff file equals `git diff $(git merge-base HEAD origin/main) HEAD` byte for byte. The rebase merges cleanly with M3-D's edit of `crates/protocol/README.md`: the paragraph on users keeps main's text, and the sentence on `parse` follows it. `crates/protocol/src/lib.rs` registers `pub mod parse;`. No crate of M3-D uses `parse`, so nothing else interacts. On this head `cargo fmt --all --check`, `cargo clippy -p protocol --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `bash scripts/tests/test_check_gitleaks.sh` and `scripts/check.sh` all pass ("check.sh: PASS 2e01794…").

I checked the parsers again against the checklist's decisions: `parse/mod.rs` (the input model, the fixed-text `ParseError`, the saturating `decimal`), `os_release.rs`, `passwd_shadow.rs`, `dpkg_status.rs`, `ss.rs`, `sshd.rs` and `nft.rs`. I found no new defect. `.gitleaks.toml` (the fixture allowlist with no `regexTarget`, and the narrow allowlist of the review records under the coordinator decision), AGENTS.md step 5, `crates/README.md`, `llms.txt` and the writing audit match the checklist.

[P3] `docs/tasks/test-2357/egm_lite_checklist.md`, "Change targets" (the `scripts/tests/test_check_gitleaks.sh` line) and "Test plan" (the gitleaks bullet) still say "cases 3, 4 and 5". Case 6, the code-review fix, is not listed. Fix: write "cases 3 to 6" in both places.

### Triage

1.  [P3] Checklist, "Change targets" and "Test plan", say "cases 3, 4 and 5" for `scripts/tests/test_check_gitleaks.sh`: PROPOSE FIX. Confirmed: the script has cases 3 to 6 (case 6 at line 141). Applied in this round, in the records folder: both places say "cases 3 to 6".

Final verdict: LGTM
