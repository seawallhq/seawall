# shellcheck shell=bash
# The GitHub issue of a scheduled job that failed. scripts/advisory-feeds.sh and scripts/drift.sh use it.

# post_issue <label> <title> <file> <bytes> <lines> <characters> <awk program> <no file> <no line>: opens the issue
# with that title, or adds a comment to the open one, for the failed run.
#
# It needs gh with a token that can write issues, and GITHUB_REPOSITORY, GITHUB_SERVER_URL and GITHUB_RUN_ID. The
# caller has a function fail, which prints its last line and ends the script. This function prints
# "<label>: OPENED #<n>" or "<label>: UPDATED #<n>".
#
# The file is untrusted, because it comes from a job that ran the code of every dependency. Only its first <bytes>
# bytes are read, and only their printable ASCII: a carriage return could end the code block of the text. The awk
# program gets them and prints the lines of the text. Its variables lines and chars are the limits <lines> and
# <characters>, which it keeps, so that the text stays below the 65,536 characters of an issue. A link, or anything
# else that is not a regular file, is not read. Without a file the text is the sentence <no file>, and without a
# line <no line>. The rest of the text is a link to the run.
#
# Only an open issue that github-actions[bot] opened counts, because anyone can open an issue with the same title in
# a public repository. When the list of issues cannot be read, nothing is written, because a second issue could open.
post_issue() {
  local label="$1" title="$2" file="$3" max_bytes="$4" max_lines="$5" max_length="$6" program="$7"
  local no_file="$8" no_line="$9" fence='```' var errors="" note="" text list number answer
  for var in GITHUB_REPOSITORY GITHUB_SERVER_URL GITHUB_RUN_ID; do
    [ -n "${!var:-}" ] || fail "$var is not set"
  done

  if [ -L "$file" ] || { [ -e "$file" ] && [ ! -f "$file" ]; }; then
    note="The file with the error lines is not a regular file, so its text is left out."
  elif [ ! -e "$file" ]; then
    note="$no_file"
  else
    # awk reads to the end, so no command of the pipe ends early.
    errors="$(head -c "$max_bytes" "$file" | LC_ALL=C tr -cd '\n\040-\176' |
      LC_ALL=C awk -v lines="$max_lines" -v chars="$max_length" "$program")"
    [ -n "$errors" ] || note="$no_line"
  fi
  text="Run: $GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  if [ -n "$errors" ]; then
    text="${fence}text"$'\n'"$errors"$'\n'"$fence"$'\n\n'"$text"
  else
    text="$note"$'\n\n'"$text"
  fi
  # The template makes mktemp use TMPDIR on macOS too.
  body="$(mktemp "${TMPDIR:-/tmp}/$label.XXXXXX")" || fail "cannot make a temporary file"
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
    echo "$label: OPENED #$number"
  else
    [[ "$number" =~ ^[1-9][0-9]*$ ]] || fail "no number for the open issue"
    gh api "repos/$GITHUB_REPOSITORY/issues/$number/comments" -F body=@"$body" >/dev/null ||
      fail "cannot comment on issue #$number"
    echo "$label: UPDATED #$number"
  fi
}
