#!/usr/bin/env bash
# drift.sh issue <folder>: opens the GitHub issue "Distribution drift" for a failed run of
# .github/workflows/drift.yml, or adds a comment to the open one (AGENTS.md, "Build and test").
#
# It needs what post_issue of scripts/lib/issue.sh needs. <folder>/log holds the output of range/up.sh --drift and
# of the case default-expected of seawall-range-test. It comes from a job that ran the code of every dependency and
# booted downloaded images, so it can hold anything. Only these lines count:
#
#   up.sh: <text>                    such as the build of each image, or why the start failed
#   FAIL <case>: <text>              the case that failed
#   <machine>-default: <text>        the differences of a machine, with "; " between two of them
#
# Each difference becomes a line of its own with its machine, so that the issue names each check.
#
# The last line is "drift: OPENED #<n>" or "drift: UPDATED #<n>" (exit 0), or "drift: FAIL <reason>" (exit 1).
set -uo pipefail

# shellcheck source=scripts/lib/issue.sh
. "$(dirname "$0")/lib/issue.sh"

fail() {
  echo "drift: FAIL $*"
  exit 1
}

if [ "$#" -ne 2 ] || [ "$1" != issue ]; then
  echo "usage: drift.sh issue <folder>" >&2
  fail "usage"
fi

# The differences are at the end of the log, so 16 MiB leave room for the output of the builds before them. 200
# lines of 200 characters stay below the 65,536 characters of an issue.
# shellcheck disable=SC2016 # the program is awk
post_issue drift "Distribution drift" "$2/log" 16777216 200 200 '
  function add(text) {
    n++
    if (n <= lines) out[n] = substr(text, 1, chars)
  }
  /^FAIL default-expected: [a-z0-9-]+-default: / { sub(/^FAIL default-expected: /, "") }
  /^[a-z0-9-]+-default: / {
    machine = substr($0, 1, index($0, ": ") + 1)
    count = split(substr($0, length(machine) + 1), parts, "; ")
    for (i = 1; i <= count; i++) add(machine parts[i])
    next
  }
  /^(up\.sh|FAIL [a-z-]+): / { add($0) }
  END {
    shown = n > lines ? lines - 1 : n
    for (i = 1; i <= shown; i++) print out[i]
    if (n > lines) print n - shown " more lines are left out. The log of the run has them."
  }' \
  "The run failed before the start of the range, or its log was lost. The page of the run says which step failed." \
  "The run gave no line about the images, the machines or a check. The log of the run says more."
