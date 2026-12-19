# Contributing

This file says how a contribution is licensed, how a change gets into the repository and how a release is made.

## License of a contribution

A contribution is licensed under the Apache License 2.0, as section 5 of [LICENSE](LICENSE) says. There is no separate contributor agreement.

Submit only work that you have the right to license.

## Process

Every change follows the process in [AGENTS.md](AGENTS.md). It starts from a task, goes through the reviews, and merges only with `scripts/merge.sh`.

To propose a change from outside, open an issue on [seawallhq/seawall](https://github.com/seawallhq/seawall/issues) that describes the change. Anyone can open one once the repository is public. The owner of the repository then creates the task and merges the result.

Commits use Conventional Commits, such as `feat:`, `fix:` and `docs:`.

## Releases

The owner makes a release. A release is a version tag `vX.Y.Z` and the GitHub release that [.github/workflows/release.yml](.github/workflows/release.yml) publishes for it.

1.  A release task comes first. It runs as every other task and merges through the process.
    *   It adds or updates the version line of [docs/install.md](docs/install.md): one line that names the release tag to check out. The first release task adds this line.
    *   When `helper/SHA256SUMS` differs from the output of `git show <last tag>:helper/SHA256SUMS`, it replaces the content of `helper/SHA256SUMS.previous` with that output. These are the lines of the last release. `helper/SHA256SUMS` on `main` already holds the new lines.
    *   At the first release, no earlier tag exists. `helper/SHA256SUMS.previous` stays empty.
2.  Create a lightweight tag `vX.Y.Z` on a commit of `main`. Push it from a clean checkout of that commit. The pre-push hook refuses any ref other than the checked-out `HEAD`, and it runs `scripts/check.sh`.
3.  The workflow checks that the tagged commit is on `main`. It rebuilds both helpers and compares them with `helper/SHA256SUMS`. The build job has no write token. A second job, which runs no build, compares the helpers again and holds the write token. It publishes the release only when they match, with both helpers, `helper/SHA256SUMS` and `helper/SHA256SUMS.previous`. GitHub refuses an empty file. While `helper/SHA256SUMS.previous` is empty, the release leaves it out, and its notes say so. A failed check publishes nothing.
4.  When an upload fails, the workflow can leave a draft release behind. A rerun then fails, because the release exists. Delete the draft with `gh release delete <tag>`, keep the tag, and rerun the job.

An operator checks the binaries of a release as [helper/install.md](helper/install.md), "Rebuild and compare", says.

## Security flaws

Report a security flaw as [SECURITY.md](SECURITY.md) says. Never open a pull request for it.
