#!/usr/bin/env bash
# Stand-in pull request records for the tests of scripts/merge.sh and scripts/rebase-clean.sh. A test sources
# this file, and so does its stand-in gh, which calls records_gh first. GH_RECORDS names a folder with:
#   body            the pull request body
#   comments.json   the issue comments of the pull request, a JSON list, or the word ERROR for a failing call
#   perm-<login>    the permission of a comment author (admin, maintain, write, read or none), or ERROR for a
#                   failing lookup. No file answers 404, as GitHub does for a user who is not a collaborator.
#   comment_fail    when it exists, gh pr comment fails
#   edit_fail       when it exists, gh pr edit fails
#   posted          the comments that gh pr comment posted, one body file each, numbered
# Each new comment gets the next id and a creation time one second after the one before.

LGTM_LINE='[✅ LGTM]'

# bare_origin <folder>: makes the bare repository that a test pushes to, with the branch main. A push starts
# maintenance in the background of the repository that receives it. Its repack can remove an object folder while
# the next push writes there, and git then refuses that push. So this repository runs none.
bare_origin() {
  git init -q --bare -b main "$1" && git -C "$1" config receive.autogc false
}

# records_gh <gh arguments>: answers the record calls of gh and returns their status, or returns 10 when the
# call is not a record call.
records_gh() {
  local login perm file n
  case "$1 $2" in
    "api repos/"*"/issues/"*"/comments?per_page=100")
      if [ "$(cat "$GH_RECORDS/comments.json" 2>/dev/null)" = ERROR ]; then
        echo "HTTP 502: Bad Gateway" >&2
        return 1
      fi
      cat "$GH_RECORDS/comments.json"
      return 0
      ;;
    "api repos/"*"/collaborators/"*"/permission")
      login="${2%/permission}"
      login="${login##*/}"
      perm="$(cat "$GH_RECORDS/perm-$login" 2>/dev/null)"
      case "$perm" in
        "")
          echo "gh: Not Found (HTTP 404)" >&2
          return 1
          ;;
        ERROR)
          echo "HTTP 500: Server Error" >&2
          return 1
          ;;
      esac
      echo "$perm"
      return 0
      ;;
    "pr comment")
      [ ! -e "$GH_RECORDS/comment_fail" ] || {
        echo "HTTP 502: Bad Gateway" >&2
        return 1
      }
      file=""
      while [ $# -gt 0 ]; do
        [ "$1" = --body-file ] && file="$2"
        shift
      done
      [ -f "$file" ] || return 1
      mkdir -p "$GH_RECORDS/posted"
      n=$(($(find "$GH_RECORDS/posted" -type f | wc -l) + 1))
      cp "$file" "$GH_RECORDS/posted/$n"
      records_comment dev "$(cat "$file")"
      return 0
      ;;
    "pr edit")
      [ ! -e "$GH_RECORDS/edit_fail" ] || {
        echo "HTTP 502: Bad Gateway" >&2
        return 1
      }
      file=""
      while [ $# -gt 0 ]; do
        [ "$1" = --body-file ] && file="$2"
        shift
      done
      [ -f "$file" ] || return 1
      cp "$file" "$GH_RECORDS/body"
      return 0
      ;;
  esac
  return 10
}

# records_comment <login> <body> [user type] [edited]: adds a comment. With "edited" as the fourth argument,
# its update time is later than its creation time.
records_comment() {
  local n created updated
  [ -f "$GH_RECORDS/comments.json" ] || echo '[]' >"$GH_RECORDS/comments.json"
  n="$(jq length "$GH_RECORDS/comments.json")"
  created="$(printf '2026-12-01T10:%02d:%02dZ' $((n / 60)) $((n % 60)))"
  updated="$created"
  [ "${4:-}" != edited ] || updated="2026-12-02T10:00:00Z"
  jq --arg login "$1" --arg body "$2" --arg type "${3:-User}" --arg created "$created" --arg updated "$updated" \
    --argjson id "$((1000 + n))" \
    '. + [{id: $id, user: {login: $login, type: $type}, body: $body, created_at: $created, updated_at: $updated}]' \
    "$GH_RECORDS/comments.json" >"$GH_RECORDS/comments.json.new" &&
    mv "$GH_RECORDS/comments.json.new" "$GH_RECORDS/comments.json"
}

# records_block <head> [spec review] [spec verdict] [diff verdict] [last reviewed head] [blocking]
# [task process]: a pull request body with the "## Records" block. The task process defaults to the form of the
# global skills repository, skills@<40 a>, which needs no commit in the fixture.
records_block() {
  printf 'Summary\n\n## Records\n\nSpec review: %s\nSpec verdict: %s\nDiff verdict: %s\nLast reviewed head: %s\nBlocking issues: %s\nTask process: %s\ncheck.sh: PASS %s\n' \
    "${2:-not required}" "${3:-none}" "${4:-Final verdict: LGTM}" "${5:-$1}" "${6:-none}" \
    "${7:-skills@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" "$1"
}

# diff_round <n> <reviewed head> [first line] [verdict] [kind]: the body of a diff round comment.
diff_round() {
  local heading="## Diff review round $1"
  [ -z "${5:-}" ] || heading="$heading ($5)"
  printf '%s\n\nReviewed head: %s\n\n%s\n\n### Triage\n\nNone.\n\n%s\n' "$heading" "$2" "${3:-$LGTM_LINE}" \
    "${4:-Final verdict: LGTM}"
}

# spec_round <n> [first line] [verdict] [more triage]: the body of a spec round comment.
spec_round() {
  printf '## Spec review round %s\n\nRound date: 2026-12-01\n\n%s\n\n### Triage\n\nNone.\n%s\n%s\n' "$1" \
    "${2:-$LGTM_LINE}" "${4:-}" "${3:-Final verdict: LGTM}"
}

# code_review [blocking]: the body of a code review comment.
code_review() {
  printf '## Code review\n\nNo issues found.\n\n### Triage\n\nNone.\n\nBlocking issues: %s\n' "${1:-none}"
}

# records_pass <head>: records that pass for the head: the block, one LGTM diff round on the head and the code
# review, all posted by dev, who has the write permission. owner has the admin permission.
records_pass() {
  mkdir -p "$GH_RECORDS"
  rm -rf "$GH_RECORDS/posted" "$GH_RECORDS/comment_fail" "$GH_RECORDS/edit_fail" "$GH_RECORDS"/perm-*
  echo '[]' >"$GH_RECORDS/comments.json"
  echo write >"$GH_RECORDS/perm-dev"
  echo admin >"$GH_RECORDS/perm-owner"
  records_block "$1" >"$GH_RECORDS/body"
  records_comment dev "$(diff_round 1 "$1")"
  records_comment dev "$(code_review)"
}
