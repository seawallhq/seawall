#!/usr/bin/env bash
# advisory-feeds.sh fetch <program> <folder>: runs seawall-fetch on every default source and prints the number
# of entries and the file size of each release.
# advisory-feeds.sh issue <folder>: opens the GitHub issue "Advisory feed changed" for a failed run, or adds a
# comment to the open one.
# .github/workflows/advisory-feeds.yml runs both, once a week and by hand (AGENTS.md, "Build and test").
#
# fetch makes <folder>, an absolute path that must not exist yet, so that no data of an earlier run counts. Its
# configuration has only the key feed_dir, so the program uses its default sources. The program converts each
# release on its own, so the releases that converted are printed also when another one failed. Its standard
# error goes to <folder>/errors, for the issue, and to the log.
#
# issue needs gh with a token that can write issues, and GITHUB_REPOSITORY, GITHUB_SERVER_URL and GITHUB_RUN_ID.
# The text holds only the error lines of seawall-fetch, in a code block, and a link to the run. A line without
# the prefix of the program, such as a panic message, is left out. Without an error line, such as after a failed
# build, the text is the link only. Only an open issue that github-actions[bot] opened counts, because anyone can
# open an issue with the same title in a public repository. When it cannot read the list of issues, it writes
# nothing, because a second issue could open.
#
# The last line is "advisory-feeds: PASS", "advisory-feeds: OPENED #<n>" or "advisory-feeds: UPDATED #<n>" (all
# exit 0), or "advisory-feeds: FAIL <reason>" (exit 1).
set -uo pipefail

title="Advisory feed changed"
fence='```'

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
# meta.json cannot be read, names no release, or names a release without a number of entries or without a file.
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
  done <<<"$rows"
  [ -z "$problem" ]
}

fetch() {
  local program="$1" folder="$2" status=0
  mkdir "$folder" "$folder/feed" || fail "cannot make $folder"
  printf '[advisories]\nfeed_dir = "%s"\n' "$folder/feed" >"$folder/config.toml" || fail "cannot write $folder/config.toml"

  "$program" --config "$folder/config.toml" 2>"$folder/errors" || status=$?
  cat "$folder/errors" >&2

  print_releases "$folder/feed/current"
  [ "$status" -eq 0 ] || fail "seawall-fetch ended with exit $status"
  [ -z "$problem" ] || fail "$problem"
  echo "advisory-feeds: PASS"
}

issue() {
  local folder="$1" var errors="" text list number answer
  for var in GITHUB_REPOSITORY GITHUB_SERVER_URL GITHUB_RUN_ID; do
    [ -n "${!var:-}" ] || fail "$var is not set"
  done

  # Every message of the program is one line of printable text with this prefix, so none can end the code block.
  if [ -f "$folder/errors" ]; then
    errors="$(LC_ALL=C grep -a '^seawall-fetch: ' "$folder/errors")"
  fi
  text="Run: $GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  if [ -n "$errors" ]; then
    text="${fence}text"$'\n'"$errors"$'\n'"$fence"$'\n\n'"$text"
  fi
  # The template makes mktemp use TMPDIR on macOS too.
  body="$(mktemp "${TMPDIR:-/tmp}/advisory-feeds.XXXXXX")" || fail "cannot make a temporary file"
  trap 'rm -f "$body"' EXIT
  printf '%s\n' "$text" >"$body" || fail "cannot write the text of the issue"

  list="$(gh api "repos/$GITHUB_REPOSITORY/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100")" ||
    fail "cannot list the open issues"
  # The list of issues also holds pull requests. An empty answer gives no output, so it is no "none".
  number="$(jq -r --arg title "$title" '
    if type != "array" then error("no list") else . end
    | [.[] | select(.title == $title and .user.login == "github-actions[bot]" and (has("pull_request") | not)) | .number]
    | min // "none"' <<<"$list")" || fail "cannot parse the open issues"

  if [ "$number" = none ]; then
    answer="$(gh api "repos/$GITHUB_REPOSITORY/issues" -f title="$title" -F body=@"$body")" ||
      fail "cannot open an issue"
    number="$(jq -r '.number' <<<"$answer")" || fail "cannot parse the new issue"
    [[ "$number" =~ ^[1-9][0-9]*$ ]] || fail "no number for the new issue"
    echo "advisory-feeds: OPENED #$number"
  else
    [[ "$number" =~ ^[1-9][0-9]*$ ]] || fail "no number for the open issue"
    gh api "repos/$GITHUB_REPOSITORY/issues/$number/comments" -F body=@"$body" >/dev/null ||
      fail "cannot comment on issue #$number"
    echo "advisory-feeds: UPDATED #$number"
  fi
}

case "$#:${1:-}" in
  3:fetch) fetch "$2" "$3" ;;
  2:issue) issue "$2" ;;
  *) usage ;;
esac
