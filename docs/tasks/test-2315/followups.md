# Follow-ups: TEST-2315

## Diff review Round 2 (fix-diff)

*   [P3] `.github/workflows/ci.yml` line 1: the header comment still says the workflow runs "on every pull request". Since the fork guard, it runs only on pull requests from a branch of this repository. Fix: add "from a branch of this repository" to the comment.
