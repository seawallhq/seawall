# Diff review: TEST-2315

## Round 1

Reviewed head: 232e5a465003934611a1f87841f09b9a5ea0b91a

[✅ LGTM]

Versions checked on 2026-12-17 (the commit date of the reviewed head): `actions/checkout` v7.0.1, `actions/setup-node` v7.2.0 and `actions/setup-python` v7.1.0 are the latest releases, and their tags resolve to the commits pinned in `.github/workflows/ci.yml`. rustup 1.29.3 (`release-stable.toml`), cargo-deny 0.22.3, gitleaks v8.30.1, shellcheck v0.12.0 and jq 1.8.2 are the latest releases. Node.js 26.15.0 is the newest LTS line (the 27.0.0 builds are alphas), and Python 3.15.3 is the newest stable build in `actions/python-versions` (3.16.0 is an alpha). Each SHA-256 in `ci.yml` matches its published source: `rustup-init.sha256`, the cargo-deny `.sha256`, `gitleaks_8.30.1_checksums.txt`, the jq `sha256sum.txt`, and the GitHub asset digest for shellcheck. The archive layouts match the paths added to `GITHUB_PATH`: `cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny`, `shellcheck-v0.12.0/shellcheck`, and `gitleaks` at the archive root. The Rust toolchain pin (1.100.1) is not changed. I found no version problem.

I also checked these points and found no problem. `shell: bash` runs with `-eo pipefail`, so `scripts/check.sh 2>&1 | tee ... || status=$?` captures the script's exit code. The last-line `case` rejects `-dirty`, `tool-skips=` and any line other than PASS. Nothing is written into the checkout before `scripts/check.sh` runs (no `package.json`, so `actions/setup-node` does not cache). The shell tests set their own git identity. `ci.yml` parses as YAML. The repository is private, as the fork-guard exclusion assumes. The new paragraph in AGENTS.md "Build and test" and the `ci.yml` line in `docs/designs/seawall.md` match the workflow.

[P2] docs/tasks/test-2315/egm_lite_checklist.md, "Blind-spot risks" (lines 70-72): all three lines still carry [⚠️ UNVERIFIED] at diff review. These are the `seawall` scale set, the runner image and the network policy. No evidence for them can exist before the push, and the empirical `ci` run is already scheduled as the last change target. That is the [⏳ ACK] case of the legend. Fix: re-tag the three lines as [⏳ ACK] and point each one to the empirical-test change target. After the `ci` run on `seawall` passes, record its run id as the evidence and mark the lines as verified.

### Triage

*   [1] [P2] PROPOSE FIX: the three "Blind-spot risks" lines (the `seawall` scale set, its runner image and its network policy) can have no evidence before the push, and the empirical `ci` run is scheduled as the last change target. That is the `[⏳ ACK]` case of the legend. The checklist now tags the three lines `[⏳ ACK]` and points each one to the empirical-test change target, which records the run id as the evidence. The change is in the records folder only, so it needs no new round (rule 5). Trivial and clearly right, so it is not in `followups.md`.

Final verdict: LGTM
