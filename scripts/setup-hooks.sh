#!/usr/bin/env bash
# Points this clone, and all its worktrees, at the hooks in .githooks.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
git config core.hooksPath .githooks
echo "setup-hooks: core.hooksPath is .githooks"
