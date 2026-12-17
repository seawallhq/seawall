#!/usr/bin/env bash
# Tests that scripts/merge.sh rejects bad arguments before it contacts GitHub.
set -uo pipefail
root="$(git rev-parse --show-toplevel)"
for args in "" "abc" "1 2" "--dry-run"; do
  # shellcheck disable=SC2086
  bash "$root/scripts/merge.sh" $args >/dev/null 2>&1
  status=$?
  if [ "$status" -ne 2 ]; then
    echo "FAIL merge usage: args '$args' exited $status, want 2"
    exit 1
  fi
done
echo "test_merge_usage: ok"
