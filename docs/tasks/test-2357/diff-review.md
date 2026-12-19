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
