#!/usr/bin/env bash
# Tests that scripts/merge.sh rejects bad arguments before it contacts GitHub, and prints its usage line.
set -uo pipefail
root="$(git rev-parse --show-toplevel)"
want="usage: scripts/merge.sh [--dry-run | --check-only] <pr-number>"
for args in "" "abc" "1 2" "--dry-run" "--check-only" "--dry-run --check-only 1" "--check-only --dry-run 1" "--other 1"; do
  # shellcheck disable=SC2086
  output="$(bash "$root/scripts/merge.sh" $args 2>&1)"
  status=$?
  if [ "$status" -ne 2 ]; then
    echo "FAIL merge usage: args '$args' exited $status, want 2"
    exit 1
  fi
  if [ "$output" != "$want" ]; then
    echo "FAIL merge usage: args '$args' printed '$output', want '$want'"
    exit 1
  fi
done
echo "test_merge_usage: ok"
