# Diff review: TEST-2366

## Round 1

Reviewed head: 13c9a21ea95445b64d727e3bf7c10ae2b6d856e8

[P1] CONTRIBUTING.md lines 23-25 ("Releases", step 1): the whole release task depends on "When `helper/SHA256SUMS` changed since the last release", and the version line of `docs/install.md` sits inside that task. This contradicts HS2 (docs/designs/check_library.md line 921). HS2 gives every version a release task, with `docs/install.md` (Modify: the version line) among its files. Only the move of lines into `.previous` depends on a helper change (line 250: "The release that changes the helper moves the old lines into it"). Failure: suppose v0.2.0 changes only the gateway and leaves `helper/SHA256SUMS` alone. Then the owner who follows step 1 runs no release task, tags, and publishes, and `docs/install.md` still tells operators to check out v0.1.0. Step 1 also says nothing about the first release, which has no `<last tag>` to run `git show` on, yet line 25 says the first release task adds the version line. Fix: make the release task unconditional ("A release task comes first."), with two bullets. (a) Always add or update the version line of `docs/install.md`. (b) Only when `helper/SHA256SUMS` differs from `git show <last tag>:helper/SHA256SUMS`, replace `helper/SHA256SUMS.previous` with the last release's lines. At the first release, when no earlier tag exists, `.previous` stays empty. Update the checklist's "Decisions" entry for `CONTRIBUTING.md` to match.

[P3] llms.txt line 49 still describes [CONTRIBUTING.md](CONTRIBUTING.md) as "the contribution terms". The file now also says how a release is made (its own first line was changed to say so). Fix: "the contribution terms and how a release is made". Optional, and outside the rule 18 audit scope, because llms.txt is an index.

[P3] .github/workflows/release.yml lines 6-7 (header comment) and AGENTS.md line 56 say the release has `helper/SHA256SUMS.previous` as an asset, without "when it is not empty". The publish step (lines 90-91) and CONTRIBUTING.md step 3 say it is left out while empty. Fix: add "when it is not empty" in both places, so that the header and AGENTS.md match the step.

### Triage

1.  [P1] PROPOSE FIX. HS2 (check_library.md "How the tasks are cut", item 2) gives the release task of every version the version line of `docs/install.md`, and line 250 makes only the move into `.previous` depend on a helper change. `CONTRIBUTING.md` step 1 now starts "A release task comes first." without a condition. It always adds or updates the version line, replaces `helper/SHA256SUMS.previous` only when `helper/SHA256SUMS` differs from `git show <last tag>:helper/SHA256SUMS`, and keeps `.previous` empty at the first release, when no earlier tag exists. The checklist's "Decisions" entry for `CONTRIBUTING.md` matches.
2.  [P3] PROPOSE FIX. `llms.txt` describes `CONTRIBUTING.md` as "the contribution terms and how a release is made". Fixed in this round, so no follow-up.
3.  [P3] PROPOSE FIX. The header comment of `.github/workflows/release.yml` and the `release.yml` paragraph of AGENTS.md "Build and test" say `helper/SHA256SUMS.previous` is an asset "when it is not empty", as the publish step does. Fixed in this round, so no follow-up.

Final verdict: findings 3 (1 P1, 2 P3)

## Round 2

Reviewed head: bc4695e1968ffba788ef6f7d6c3257e85649f6dc

[✅ LGTM]

[P3] CONTRIBUTING.md:29 (step 4, "Releases"): the text says a failed upload can leave a draft release, and that a rerun then fails because the release exists. As far as I know, `gh release create` deletes its own draft when an asset upload fails (cleanupDraftRelease in the gh source), and the GitHub API allows a second draft for the same tag. So the rerun failure the step describes may never happen. Fix: before the first release, check the gh source of the version on the runner image. Then shorten step 4 to "When a run fails after the release exists, delete it with `gh release delete <tag>`, keep the tag, and rerun the job", or keep the step as a fallback and drop the claim that a rerun fails.

[P3] docs/tasks/test-2366/egm_lite_checklist.md, "Unverified blind-spot risks", third item: the [⏳ ACK] has no scheduled empirical test under "## Deferred empirical tests". Only followups.md holds the fork rehearsal. Fix: add a line under "Deferred empirical tests" for the first release run, or the fork rehearsal, so the ACK points to a scheduled check.

Checked and found sound: the tag filter, `permissions: {}` with `contents: write` only on job `release`, `persist-credentials: false`, and `GH_TOKEN` only in the publish step. The rustup 1.29.4 pin and its SHA-256 match `integration.yml`. `actions/checkout` is pinned to 3d3c42e5aac5ba805825da76410c181273ba90b1, the sha of v7.0.1, which is still the newest release today. The rustup tag list also has 1.29.4 as the newest. The `fetch-depth: 0` checkout gives `origin/main` for the `--is-ancestor` check. `helper-build --check` writes `target/helper/seawall-helper-{x86_64,aarch64}` (check_library.md "Reproducible builds") and uses rust-lld, so the job needs no extra linker package. Both the workflow and CONTRIBUTING.md handle the empty `helper/SHA256SUMS.previous` (0 bytes on main). The HS2 text in CONTRIBUTING.md agrees with check_library.md HS2 and "`helper/SHA256SUMS`", and the pre-push hook allows a lightweight tag pushed from a clean checkout of HEAD. AGENTS.md "Build and test", docs/designs/seawall.md section 1, check_library.md task 12 (`ubuntu-26.04`) and llms.txt agree with the workflow. The checklist has `## Gate changes` naming `.github/workflows/release.yml` and no `Accepted by:` line. "## Writing audit" holds all three skills for CONTRIBUTING.md, the one user-facing document that changed.

### Triage

1.  [P3] PROPOSE FIX. The step 4 text of `CONTRIBUTING.md` "Releases" may describe a rerun failure that `gh release create` does not produce, since it may delete its own draft after a failed upload. The round passed, and `CONTRIBUTING.md` is outside the records folder, so the fix goes to `followups.md`: check the gh source of the runner's version before the first release, then shorten step 4 or drop the claim that a rerun fails.
2.  [P3] PROPOSE FIX. "## Deferred empirical tests" of the checklist now has a line for the first run of the release workflow, the first real release or the fork rehearsal of `followups.md`, so the third [⏳ ACK] of "Unverified blind-spot risks" points to a scheduled check. Fixed in this round, inside the records folder, so no follow-up.

Final verdict: LGTM

## Round 3 (fix-diff)

Reviewed head: 99130e3c37f7419021f16839613642cfa1a4572d

[✅ LGTM]

[P3] .github/workflows/release.yml lines 11 to 16: the header comment line 13 runs to about 150 characters while the rest of the header wraps near 105, and its "It runs on a GitHub-hosted runner" now follows "the job "publish" runs no cargo", so "It" reads as the job "publish" rather than the workflow. Fix: rewrap the paragraph and start that sentence with "The workflow runs on GitHub-hosted runners, never on self-hosted ones, and uses no secret other than each job's own token."

[P3] docs/tasks/test-2366/egm_lite_checklist.md "Decisions", "Rust": "The job has `timeout-minutes: 60`" still speaks of one job. After the split, only the job `build` has 60, and `publish` has 15. Fix: "The job `build` has `timeout-minutes: 60`, as `integration.yml` has, and the job `publish` has 15."

Notes on what was checked (no finding):
- The split matches code review finding 1: `build` has `contents: read` and runs the cargo build; `publish` (`needs: build`, `contents: write`, `timeout-minutes: 15`) runs no cargo and checks out with `persist-credentials: false`. The token reaches `gh` only in the publish step.
- Artifact layout: both upload paths share the directory `target/helper`, so the artifact holds the two files at its root, and the download to `target/helper` restores the paths that the publish step names. `sha256sum --strict -c "$GITHUB_WORKSPACE/helper/SHA256SUMS"`, run in `target/helper`, matches the two-space lines `<sha>  seawall-helper-x86_64` and `<sha>  seawall-helper-aarch64` that crates/xtask writes. A missing or changed file fails the step. The sums come from the publish job's own checkout of the tagged commit, never from the artifact, so the build job cannot swap the reference. download-artifact v8 has the path-traversal fix of the 4.1.3 advisory.
- Rule 20: on 2026-12-19, the date of the head commit, `actions/upload-artifact` v7.0.2 (`cf430e030ddbb5b0abf93d22962f4752f3646cd9`), `actions/download-artifact` v8.0.2 (`9000827ccba6bdab643e8b6fd33ac0654aef8333`, a commit object) and `actions/checkout` v7.0.1 are each the newest release, and each is pinned by its tag's commit sha.
- Documentation: AGENTS.md "Build and test", CONTRIBUTING.md "Releases" step 3, docs/designs/seawall.md, docs/designs/check_library.md task 12 and the checklist's "Gate changes" all describe the two jobs as the workflow has them. No other document still says the workflow has one job `release`. The writing audit has an entry for the CONTRIBUTING.md edit for each of the three skills.
- followups.md holds code review findings 2 to 5, and "Deferred empirical tests" now schedules the [⏳ ACK] item.

### Triage

1.  [P3] PROPOSE FIX. The header comment of `.github/workflows/release.yml` has one overlong line, and its sentence "It runs on a GitHub-hosted runner" now reads as if "It" were the job `publish`. The round passed, and release.yml is outside the records folder, so the fix goes to `followups.md`: rewrap the paragraph and start the sentence with "The workflow runs on GitHub-hosted runners".
2.  [P3] PROPOSE FIX. "Decisions", "Rust" of the checklist now says the job `build` has `timeout-minutes: 60`, as `integration.yml` has, and the job `publish` has 15. Fixed in this round, inside the records folder, so no follow-up.

Final verdict: LGTM

## Round 4 (rebase)

Reviewed head: c71c436813eff98cd6b50b661877912db17ca437

[✅ LGTM]

scripts/rebase-clean.sh checked the clean claim of AGENTS.md rule 6: the rebase stopped on no conflict, the last reviewed head is an ancestor of the old head with only the records folder changed after it, and the range-diff pairs all 11 task commits with no changed added or removed line and no changed file header line.

*   Old base: cfe74a978d5144acfc1f8eeffecc33b7393c49cb
*   Old head: 27381d2284dc2a07213ae95b26914d493bb33495
*   New base: 7835d0ebf1ae78d6e810b4d5f6ca19a6e1cb1437
*   New head: c71c436813eff98cd6b50b661877912db17ca437
*   Last reviewed head: 99130e3c37f7419021f16839613642cfa1a4572d
*   Range-diff file: rebase-clean-test-2366-round-4.range-diff (git range-diff --creation-factor=100 old base..old head new base..new head)
*   Commit pairs:

    ```text
     1:  b1e7e37 =  1:  7535c58 docs: checklist of TEST-2366
     2:  13d2fd1 =  2:  11b65b0 docs: triage spec review round 1 of TEST-2366
     3:  13c9a21 =  3:  1ca4d7c feat: release workflow (TEST-2366)
     4:  bc4695e =  4:  d951063 fix: diff review round 1 of TEST-2366
     5:  2d99faa =  5:  77134c5 docs: triage diff review round 2 of TEST-2366
     6:  b377899 =  6:  4d74dee docs: record the code review of TEST-2366
     7:  99130e3 =  7:  7995560 fix: code review of TEST-2366
     8:  3d2af3a =  8:  98913f6 docs: triage diff review round 3 of TEST-2366
     9:  581ebcb =  9:  6242361 docs: record no blocking issues for TEST-2366
    10:  f013fac = 10:  5d2cd6d docs: diff review verdict line (TEST-2366)
    11:  27381d2 = 11:  c71c436 docs: owner accepts the gate changes (TEST-2366)
    ```

### Triage

None: a scripted clean rebase.

Final verdict: LGTM
