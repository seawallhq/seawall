#!/usr/bin/env bash
# advisory-feeds.sh fetch <program> <folder>: runs seawall-fetch on every default source and prints the number
# of entries and the file size of each release.
# advisory-feeds.sh issue <folder>: opens the GitHub issue "Advisory feed changed" for a failed run, or adds a
# comment to the open one.
# .github/workflows/advisory-feeds.yml runs both, once a week and by hand (AGENTS.md, "Build and test").
#
# fetch makes <folder>, an absolute path that must not exist yet, so that no data of an earlier run counts. Its
# configuration has only the key feed_dir, so the program uses its default sources. The program converts each
# release on its own, so the releases that converted are printed also when another one failed. A release with no
# entry is a failure, because a live feed always has fixes for a supported release. The standard error of the
# program goes to <folder>/errors, for the issue, and to the log. A problem that this script finds in the converted
# data goes there too, with the prefix "advisory-feeds: ".
#
# issue needs what post_issue of scripts/lib/issue.sh needs. <folder>/errors comes from a job that ran the code of
# every dependency, so it can hold anything. Only lines with one of the two prefixes count.
#
# The last line is "advisory-feeds: PASS", "advisory-feeds: OPENED #<n>" or "advisory-feeds: UPDATED #<n>" (all
# exit 0), or "advisory-feeds: FAIL <reason>" (exit 1).
set -uo pipefail

# shellcheck source=scripts/lib/issue.sh
. "$(dirname "$0")/lib/issue.sh"

# 50 lines of 500 characters stay well below the 65,536 characters of an issue.
max_bytes=1048576
max_lines=50
max_length=500

fail() {
  echo "advisory-feeds: FAIL $*"
  exit 1
}

usage() {
  echo "usage: advisory-feeds.sh fetch <program> <folder>" >&2
  echo "       advisory-feeds.sh issue <folder>" >&2
  fail "usage"
}

# print_releases <generation folder>: prints one line for each release. Returns 1 and sets problem when
# meta.json cannot be read, names no release, or names a release without a number of entries, without a file or with
# no entry.
print_releases() {
  local meta="$1/meta.json" rows id entries size
  problem=""
  if [ ! -f "$meta" ]; then
    problem="no meta.json"
    return 1
  fi
  rows="$(jq -r '.releases | to_entries[]
    | "\(.key) \(.value.entries | if type == "number" then . else error("no number of entries") end)"' "$meta")" || {
    problem="cannot read meta.json"
    return 1
  }
  if [ -z "$rows" ]; then
    problem="no release in meta.json"
    return 1
  fi
  while read -r id entries; do
    if ! size="$(wc -c 2>/dev/null <"$1/$id.json")"; then
      problem="${problem:-no file for $id}"
      continue
    fi
    # The wc of macOS pads the number with spaces.
    echo "$id: $entries entries, ${size//[[:space:]]/} bytes"
    if [ "$entries" = 0 ]; then
      problem="${problem:-no entry for $id}"
    fi
  done <<<"$rows"
  [ -z "$problem" ]
}

fetch() {
  local program="$1" folder="$2" status=0
  mkdir "$folder" "$folder/feed" || fail "cannot make $folder"
  printf '[advisories]\nfeed_dir = "%s"\n' "$folder/feed" >"$folder/config.toml" || fail "cannot write $folder/config.toml"

  "$program" --config "$folder/config.toml" 2>"$folder/errors" || status=$?
  cat "$folder/errors" >&2

  print_releases "$folder/feed/current" || echo "advisory-feeds: $problem" >>"$folder/errors"
  [ "$status" -eq 0 ] || fail "seawall-fetch ended with exit $status"
  [ -z "$problem" ] || fail "$problem"
  echo "advisory-feeds: PASS"
}

issue() {
  # shellcheck disable=SC2016 # the program is awk
  post_issue advisory-feeds "Advisory feed changed" "$1/errors" "$max_bytes" "$max_lines" "$max_length" \
    '/^(seawall-fetch|advisory-feeds): / && n < lines { print substr($0, 1, chars); n++ }' \
    "The run failed before the conversion, or its error lines were lost. The log of the run says which step failed." \
    "The conversion started and gave no error line. The log of the run says more."
}

case "$#:${1:-}" in
  3:fetch) fetch "$2" "$3" ;;
  2:issue) issue "$2" ;;
  *) usage ;;
esac
