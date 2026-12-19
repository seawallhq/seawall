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
