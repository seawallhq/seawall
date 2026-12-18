#!/usr/bin/env bash
# CUJ 6 as a scripted test: scripts/verify_chain.py on a copy of the fixed sample record in
# crates/evidence/tests/sample/, whole and with edits. The Rust test "Sample written by the crate"
# shows that the crate writes the same bytes, so the two together show that the crate and the
# verifier agree on the sample.
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
verifier="$root/scripts/verify_chain.py"
sample="$root/crates/evidence/tests/sample"
anchor="$sample/last-fingerprint"
fingerprint="$(tr -d '\n' <"$anchor")"

work="$(mktemp -d "${TMPDIR:-/tmp}/verify-chain.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_verify_chain: FAIL $1"
  failures=$((failures + 1))
}

# Copies the sample record into a new folder of its own and prints the folder. It runs in a
# subshell, so it takes a new folder from mktemp rather than from a counter.
fresh() {
  local dir
  dir="$(mktemp -d "$work/case.XXXXXX")" || exit 1
  cp "$sample"/record/evidence-*.jsonl "$dir/"
  printf '%s\n' "$dir"
}

# Runs the verifier with the given arguments and keeps its exit code and output.
out=""
code=0
run() {
  out="$(python3 "$verifier" "$@" 2>&1)"
  code=$?
}

# expect <case> <exit code> [text the output must hold ...]
expect() {
  local name="$1" want="$2"
  shift 2
  if [ "$code" -ne "$want" ]; then
    fail "$name: exit $code, expected $want: $out"
    return
  fi
  local text
  for text in "$@"; do
    case "$out" in
      *"$text"*) ;;
      *) fail "$name: output does not hold '$text': $out" ;;
    esac
  done
}

# Rewrites line <n> of <file> with the sed substitution <expr>.
edit_line() {
  sed "$2s$3" "$1" >"$1.new" && mv "$1.new" "$1"
}

f1=evidence-000001.jsonl
f2=evidence-000002.jsonl

# The whole sample with its anchor.
dir="$(fresh)"
run --anchor "$anchor" "$dir"
expect "whole sample" 0
last_line="$(printf '%s\n' "$out" | tail -n 1)"
if [ "$last_line" != "verify_chain: OK $fingerprint anchor matches" ]; then
  fail "whole sample: last line is '$last_line'"
fi

# One character changed inside the time string of line 2 of the first file.
dir="$(fresh)"
edit_line "$dir/$f1" 2 '/"time":"2026-12-17T10:01:00Z"/"time":"2026-12-17T10:01:09Z"/'
run "$dir"
expect "edited line" 1 "$f1:3:" "prev"

# A line removed.
dir="$(fresh)"
sed '2d' "$dir/$f1" >"$dir/$f1.new" && mv "$dir/$f1.new" "$dir/$f1"
run "$dir"
expect "removed line" 1 "$f1:2:"

# Two lines swapped.
dir="$(fresh)"
{ sed -n '2p' "$dir/$f1"; sed -n '1p' "$dir/$f1"; sed -n '3,$p' "$dir/$f1"; } >"$dir/$f1.new"
mv "$dir/$f1.new" "$dir/$f1"
run "$dir"
expect "swapped lines" 1 "$f1:1:"

# The last line of the first file edited, so the break is across the file boundary.
dir="$(fresh)"
edit_line "$dir/$f1" 4 '/"time":"2026-12-17T10:02:01Z"/"time":"2026-12-17T10:02:02Z"/'
run "$dir"
expect "edit before the file boundary" 1 "$f2:1:" "prev"

# A whole chain with an anchor that holds another fingerprint.
dir="$(fresh)"
other="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
printf '%s\n' "$other" >"$work/other-anchor"
run --anchor "$work/other-anchor" "$dir"
expect "anchor mismatch" 1 "verify_chain: ANCHOR MISMATCH last $fingerprint anchor $other"

# A torn tail: bytes with no line feed at the end of the last file.
dir="$(fresh)"
printf '{"v":1,"insta' >>"$dir/$f2"
run "$dir"
expect "torn tail" 1 "$f2:4:" "no line feed"

# A gap in the file numbers.
dir="$(fresh)"
mv "$dir/$f2" "$dir/evidence-000003.jsonl"
run "$dir"
expect "gap in the file numbers" 1 "missing file"

# An empty first file.
dir="$(fresh)"
: >"$dir/$f1"
run "$dir"
expect "empty first file" 1 "empty file before the last file"

# A duplicate key, in a nested object of outputs.
dir="$(fresh)"
edit_line "$dir/$f1" 2 '/"approver":"operator"/"approver":"operator","approver":"x"/'
run "$dir"
expect "duplicate key" 1 "$f1:2:" "duplicate key"

# A state that the kind does not allow.
dir="$(fresh)"
edit_line "$dir/$f1" 3 '/"state":null/"state":"applied"/'
run "$dir"
expect "state not allowed" 1 "$f1:3:" "does not allow state applied"

# A `control` line, the kind of `stop` and `resume`, with state null and with a state. The edit
# of the last line breaks no chain.
dir="$(fresh)"
edit_line "$dir/$f2" 3 '/"kind":"refusal"/"kind":"control"/'
run "$dir"
expect "control line" 0 "verify_chain: OK"
dir="$(fresh)"
edit_line "$dir/$f2" 3 '/"kind":"refusal"/"kind":"control"/; 3s/"state":null/"state":"applied"/'
run "$dir"
expect "control line with a state" 1 "$f2:3:" "does not allow state applied"

# A seq of true.
dir="$(fresh)"
edit_line "$dir/$f1" 1 '/"seq":1,/"seq":true,/'
run "$dir"
expect "seq true" 1 "$f1:1:" "seq is not an unsigned integer"

# A number 1e400 in inputs.
dir="$(fresh)"
edit_line "$dir/$f1" 1 '/"port":22/"port":1e400/'
run "$dir"
expect "number out of range" 1 "$f1:1:" "out of range"

# Arrays and objects nested in the last line, at the depth that serde_json allows, one deeper
# and far deeper. The edit of the last line breaks no chain.
nested() {
  local open="" close="" i
  for ((i = 0; i < $1; i++)); do
    open+="["
    close+="]"
  done
  printf '%s%s' "$open" "$close"
}
dir="$(fresh)"
edit_line "$dir/$f2" 3 "/\"inputs\":{}/\"inputs\":$(nested 126)/"
run "$dir"
expect "nesting at the limit" 0 "verify_chain: OK"
dir="$(fresh)"
edit_line "$dir/$f2" 3 "/\"inputs\":{}/\"inputs\":$(nested 127)/"
run "$dir"
expect "nesting past the limit" 1 "$f2:3:" "nest deeper than 127"
dir="$(fresh)"
edit_line "$dir/$f2" 3 "/\"inputs\":{}/\"inputs\":$(nested 3000)/"
run "$dir"
expect "nesting far past the limit" 1 "$f2:3:" "nest deeper than 127"

# An integer literal too large for a 64-bit float in the last line.
dir="$(fresh)"
edit_line "$dir/$f2" 3 "/\"inputs\":{}/\"inputs\":1$(printf '0%.0s' {1..400})/"
run "$dir"
expect "integer out of range" 1 "$f2:3:" "out of range"

# A string that holds a lone surrogate.
dir="$(fresh)"
edit_line "$dir/$f1" 1 '/"check":"ssh-password-login"/"check":"\\ud800"/'
run "$dir"
expect "surrogate" 1 "$f1:1:" "surrogate"

# A directory with no record files, with the sample's anchor.
mkdir -p "$work/empty"
run --anchor "$anchor" "$work/empty"
expect "no record files" 1 "ANCHOR MISMATCH"

# An empty last file.
dir="$(fresh)"
: >"$dir/evidence-000003.jsonl"
run --anchor "$anchor" "$dir"
expect "empty last file" 0 "verify_chain: OK $fingerprint anchor matches"

# A missing directory.
run "$work/missing"
expect "missing directory" 2

# An anchor file with text that is not a fingerprint.
dir="$(fresh)"
printf 'not a fingerprint\n' >"$work/bad-anchor"
run --anchor "$work/bad-anchor" "$dir"
expect "malformed anchor" 2

if [ "$failures" -ne 0 ]; then
  echo "test_verify_chain: FAIL $failures case(s)"
  exit 1
fi
echo "test_verify_chain: PASS"
