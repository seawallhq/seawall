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

## Round 2 (fix-diff)

Reviewed head: 220e2108fc13fe5409dde4deb991172b2a7f26e1

[✅ LGTM]

Scope: the fixes of `git diff 232e5a465003934611a1f87841f09b9a5ea0b91a` at head 220e2108fc13fe5409dde4deb991172b2a7f26e1, which are the two code-review fixes in `.github/workflows/ci.yml`, the AGENTS.md "Build and test" paragraph, and the records.

I checked these points and found no problem:

*   Fork guard (`.github/workflows/ci.yml` lines 29-32): `if: github.event.pull_request.head.repo.full_name == github.repository` is at job level, before `runs-on`. A skipped job is never sent to a runner, so fork code does not reach `seawall`. The only trigger is `pull_request`, so `github.event.pull_request` is always set. A pull request from a branch of this repository has the same `full_name`, so it runs as before. The job is not a required gate (`scripts/merge.sh` does not wait for it), so a skipped fork run blocks nothing.
*   libc6-dev check (`.github/workflows/ci.yml` line 62): `dpkg -s libc6-dev` uses the same pattern as the existing `libatomic1` check and adds the package only when it is missing. When `cc` is also missing, `build-essential` and `libc6-dev` are both installed, which is harmless. The step comment ("cc and libc6-dev link the Rust build") now matches the code. The fix adds no version pin, so rule 20 does not apply.
*   AGENTS.md "Build and test": the new sentences match the guard ("every pull request from a branch of this repository", and fork pull requests do not start the job).
*   Records: the checklist's "Code-review fixes" section and the changed "Pre-review exclusions" line match the code. `code-review.md` ends its triage without a `Blocking issues: none` line. That line is written by a later step (rule 3), not by this fix.

[P3] `.github/workflows/ci.yml` line 1: the header comment still says the workflow runs "on every pull request", but now it runs only on pull requests from branches of this repository. Fix: add "from a branch of this repository" to the comment. A change to `ci.yml` would need another fix-diff round, so record this as a follow-up and do not fix it now.

[P3] `docs/tasks/test-2315/egm_lite_checklist.md`, "Change targets", the apt-step bullet: it still names only the `command -v cc` and `dpkg -s libatomic1` checks. The new `dpkg -s libc6-dev` check is described only under "Code-review fixes", and `docs/designs/seawall.md` line 385 still says "on pull requests" with no word about forks. Fix: update the bullet in the records (no new round under rule 5). The design line is accurate enough to leave as it is.

### Triage

*   [1] [P3] PROPOSE FIX, deferred: the header comment of `.github/workflows/ci.yml` should say that the workflow runs on pull requests from a branch of this repository. A change to `ci.yml` after the reviewed head would need a new round (rule 5), so the fix goes to `followups.md`.
*   [2] [P3] PROPOSE FIX: the apt-step bullet of "Change targets" in the checklist now names the `dpkg -s libc6-dev` check too. The change is in the records folder only, so it needs no new round (rule 5). Trivial and clearly right, so it is not in `followups.md`. The design line stays as it is, as the reviewer says.

Final verdict: LGTM

## Round 3 (rebase)

Reviewed head: 71dfde8e3293e3f2987bc3dc0b84f511a10d0824

[✅ LGTM]

Clean claim checked. I ran `git range-diff --creation-factor=100 bf7a6c78ee6169fb1bcf8940075f0a6e805c6f48..e1f7d174f3f356139f7b33309f1275d3c37e86af caa7475cf66403b8971228fb9ec12feabc73c004..71dfde8e3293e3f2987bc3dc0b84f511a10d0824` in the worktree. Its output matches the range-diff file line for line (the only difference is the final newline).

- All 10 task commits pair as `=`. No line has `<` or `>`, and no pair shows a changed added or removed line or a changed file header line.
- Both ranges have 10 commits.
- The new head 71dfde8e3293e3f2987bc3dc0b84f511a10d0824 is the reviewed head and the worktree HEAD.
- The old base bf7a6c78ee6169fb1bcf8940075f0a6e805c6f48 is the merge base of the old head and `origin/main`. The new base caa7475cf66403b8971228fb9ec12feabc73c004 is `origin/main`.
- The last reviewed head 220e2108fc13fe5409dde4deb991172b2a7f26e1 is an ancestor of the old head. `git diff --name-only 220e2108fc13fe5409dde4deb991172b2a7f26e1 e1f7d174f3f356139f7b33309f1275d3c37e86af` lists only `docs/tasks/test-2315/` files: code-review.md, diff-review.md, egm_lite_checklist.md and followups.md. The old head holds no unreviewed code.

I found no findings.

### Triage

None: the reviewer found no findings.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: 2629cc9a91fde02c8c84de039e3dfa49eb008fed

[✅ LGTM]

Clean claim checked. Running the same `git range-diff --creation-factor=100 caa7475cf66403b8971228fb9ec12feabc73c004..3ecbfd45e8060f0c5399c4862b802d8298f692a3 892ff939036a3b1bd22d2d87879a61a2200578aa..2629cc9a91fde02c8c84de039e3dfa49eb008fed` in the worktree gives the same output as the round's range-diff file (they differ only in the trailing newline).

- All 11 task commits are paired with `=`. No commit is unpaired, and no pair shows a changed added or removed line or a changed file header line. Both ranges have 11 commits.
- The new head 2629cc9a91fde02c8c84de039e3dfa49eb008fed is the reviewed head and the worktree `HEAD`. No commit comes after the rebase.
- The new base 892ff939036a3b1bd22d2d87879a61a2200578aa is the merge base of the head and `origin/main`, and it is the current `origin/main`.
- The last reviewed head 71dfde8e3293e3f2987bc3dc0b84f511a10d0824 is an ancestor of the old head 3ecbfd45e8060f0c5399c4862b802d8298f692a3. `git diff --name-only` between them lists only `docs/tasks/test-2315/diff-review.md` and `docs/tasks/test-2315/egm_lite_checklist.md`, both in the records folder. So the old head holds no unreviewed code.

No findings.

### Triage

None: the reviewer found no findings.

Final verdict: LGTM
