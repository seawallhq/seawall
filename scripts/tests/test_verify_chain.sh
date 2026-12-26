#!/usr/bin/env bash
# CUJ 6 as a scripted test: scripts/verify_chain.py on copies of the five fixed samples in
# crates/evidence/tests/sample/, whole and with edits. The first four are frozen: the version 1
# sample in v1/, the mixed sample in mixed/, which continues it with version 2 lines, and the
# version 3 sample in v3/, which continues the mixed sample with version 3 lines, and
# the version 4 sample in v4/, which continues the version 3 sample with version 4 lines. The
# version 5 sample in v5/ continues the version 4 sample with version 5 lines. The Rust tests
# v1_sample_written_by_the_crate, mixed_sample_written_by_the_crate,
# v3_sample_written_by_the_crate, v4_sample_written_by_the_crate and v5_sample_written_by_the_crate
# show that the crate writes the same bytes, so together they show that the crate and the verifier
# agree on the five samples.
# The verifier also runs on the record of the sample audit folder in audit/export/, whose other files
# only `seawall evidence verify` checks.
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
verifier="$root/scripts/verify_chain.py"
sample="$root/crates/evidence/tests/sample/v1"
anchor="$sample/last-fingerprint"
fingerprint="$(tr -d '\n' <"$anchor")"
mixed="$root/crates/evidence/tests/sample/mixed"
mixed_anchor="$mixed/last-fingerprint"
mixed_fingerprint="$(tr -d '\n' <"$mixed_anchor")"
v3="$root/crates/evidence/tests/sample/v3"
v3_anchor="$v3/last-fingerprint"
v3_fingerprint="$(tr -d '\n' <"$v3_anchor")"
v4="$root/crates/evidence/tests/sample/v4"
v4_anchor="$v4/last-fingerprint"
v4_fingerprint="$(tr -d '\n' <"$v4_anchor")"
v5="$root/crates/evidence/tests/sample/v5"
v5_anchor="$v5/last-fingerprint"
v5_fingerprint="$(tr -d '\n' <"$v5_anchor")"
audit="$root/crates/evidence/tests/sample/audit"
audit_anchor="$audit/last-fingerprint"
audit_fingerprint="$(tr -d '\n' <"$audit_anchor")"

work="$(mktemp -d "${TMPDIR:-/tmp}/verify-chain.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_verify_chain: FAIL $1"
  failures=$((failures + 1))
}

# Copies a sample record, the version 1 sample or the one given, into a new folder of its own and
# prints the folder. It runs in a subshell, so it takes a new folder from mktemp rather than from
# a counter.
fresh() {
  local dir from="${1:-$sample}"
  dir="$(mktemp -d "$work/case.XXXXXX")" || exit 1
  cp "$from"/record/evidence-*.jsonl "$dir/"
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
f5=evidence-000005.jsonl
f6=evidence-000006.jsonl
f7=evidence-000007.jsonl
f8=evidence-000008.jsonl
f9=evidence-000009.jsonl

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

# The whole mixed sample with its anchor: version 1 lines and then version 2 lines.
dir="$(fresh "$mixed")"
run --anchor "$mixed_anchor" "$dir"
expect "whole mixed sample" 0 "verify_chain: OK $mixed_fingerprint anchor matches"

# A kind of version 2 in a version 1 line. The edit of the last line breaks no chain.
dir="$(fresh)"
edit_line "$dir/$f2" 3 '/"kind":"refusal"/"kind":"run"/'
run "$dir"
expect "version 2 kind in a version 1 line" 1 "$f2:3:" "kind run does not exist in version 1"

# An outcome state of version 2 in a version 1 line.
dir="$(fresh)"
edit_line "$dir/$f2" 1 '/"state":"applied"/"state":"not_started"/'
run "$dir"
expect "version 2 state in a version 1 line" 1 "$f2:1:" \
  "kind outcome does not allow state not_started in version 1"

# The whole version 3 sample with its anchor: version 1, version 2 and then version 3 lines.
dir="$(fresh "$v3")"
run --anchor "$v3_anchor" "$dir"
expect "whole version 3 sample" 0 "verify_chain: OK $v3_fingerprint anchor matches"

# One character changed in a version 3 line that is not the last line.
dir="$(fresh "$v3")"
edit_line "$dir/$f6" 1 '/"time":"2026-12-19T09:01:00Z"/"time":"2026-12-19T09:01:09Z"/'
run "$dir"
expect "edited version 3 line" 1 "$f6:2:" "prev"

# A kind of version 3 in a version 2 line.
dir="$(fresh "$v3")"
edit_line "$dir/$f2" 4 '/"kind":"run"/"kind":"proof"/'
run "$dir"
expect "version 3 kind in a version 2 line" 1 "$f2:4:" "kind proof does not exist in version 2"

# An outcome state of version 3 in a version 2 line.
dir="$(fresh "$v3")"
edit_line "$dir/$f5" 2 '/"state":"watch_failed"/"state":"completed"/'
run "$dir"
expect "version 3 state in a version 2 line" 1 "$f5:2:" \
  "kind outcome does not allow state completed in version 2"

# A state of `proof` in a version 3 outcome line.
dir="$(fresh "$v3")"
edit_line "$dir/$f7" 3 '/"state":"stopped"/"state":"proved"/'
run "$dir"
expect "outcome with a proof state" 1 "$f7:3:" \
  "kind outcome does not allow state proved in version 3"

# A `discovery` line with a state.
dir="$(fresh "$v3")"
edit_line "$dir/$f6" 3 '/"state":null/"state":"proved"/'
run "$dir"
expect "discovery with a state" 1 "$f6:3:" \
  "kind discovery does not allow state proved in version 3"

# A kind of version 2 in a version 3 line. The edit of the last line breaks no chain.
dir="$(fresh "$v3")"
edit_line "$dir/$f7" 3 '/"kind":"outcome"/"kind":"run"/; 3s/"state":"stopped"/"state":null/'
run "$dir"
expect "version 2 kind in a version 3 line" 0 "verify_chain: OK"

# The whole version 4 sample with its anchor: lines of all four versions.
dir="$(fresh "$v4")"
run --anchor "$v4_anchor" "$dir"
expect "whole version 4 sample" 0 "verify_chain: OK $v4_fingerprint anchor matches"

# One character changed in a version 4 line that is not the last line of its file.
dir="$(fresh "$v4")"
edit_line "$dir/$f7" 4 '/"time":"2026-12-20T09:00:00Z"/"time":"2026-12-20T09:00:09Z"/'
run "$dir"
expect "edited version 4 line" 1 "$f7:5:" "prev"

# A kind of version 4 in a version 3 line.
dir="$(fresh "$v4")"
edit_line "$dir/$f6" 3 '/"kind":"discovery"/"kind":"draft"/'
run "$dir"
expect "version 4 kind in a version 3 line" 1 "$f6:3:" "kind draft does not exist in version 3"

# A state of version 4 in a version 3 line.
dir="$(fresh "$v4")"
edit_line "$dir/$f7" 3 '/"state":"stopped"/"state":"answered"/'
run "$dir"
expect "version 4 state in a version 3 line" 1 "$f7:3:" \
  "kind outcome does not allow state answered in version 3"

# A `model_call` line with no state.
dir="$(fresh "$v4")"
edit_line "$dir/$f7" 5 '/"state":"answered"/"state":null/'
run "$dir"
expect "model_call with no state" 1 "$f7:5:" \
  "kind model_call does not allow state null in version 4"

# A `draft` line with a state.
dir="$(fresh "$v4")"
edit_line "$dir/$f8" 1 '/"state":null/"state":"answered"/'
run "$dir"
expect "draft with a state" 1 "$f8:1:" "kind draft does not allow state answered in version 4"

# A kind of version 2 in a version 4 line. The edit of the last line breaks no chain.
dir="$(fresh "$v4")"
edit_line "$dir/$f9" 2 '/"kind":"evaluation"/"kind":"run"/'
run "$dir"
expect "version 2 kind in a version 4 line" 0 "verify_chain: OK"
if [ "$out" = "verify_chain: OK $v4_fingerprint" ]; then
  fail "version 2 kind in a version 4 line: the edit changed nothing"
fi

# The whole version 5 sample with its anchor: lines of all five versions, two `decline` lines last.
dir="$(fresh "$v5")"
run --anchor "$v5_anchor" "$dir"
expect "whole version 5 sample" 0 "verify_chain: OK $v5_fingerprint anchor matches"

# One character changed in the reason of a `decline` line.
dir="$(fresh "$v5")"
edit_line "$dir/$f9" 3 '/our own tool/our own tooI/'
run "$dir"
expect "edited decline line" 1 "$f9:4:" "prev"

# A `decline` line in version 4.
dir="$(fresh "$v5")"
edit_line "$dir/$f9" 3 '/^{"v":5,/{"v":4,/'
run "$dir"
expect "decline in a version 4 line" 1 "$f9:3:" "kind decline does not exist in version 4"

# The record of the sample audit folder with its anchor.
run --anchor "$audit_anchor" "$audit/export/record"
expect "record of the audit folder" 0 "verify_chain: OK $audit_fingerprint anchor matches"

# A v of 6.
dir="$(fresh)"
edit_line "$dir/$f1" 1 '/^{"v":1,/{"v":6,/'
run "$dir"
expect "v 6" 1 "$f1:1:" "v is 6, not from 1 to 5"

# A version 1 line after a version 2 line: the check line of version 2 in the mixed sample set to
# v 1, which version 1 also allows for its kind and state.
dir="$(fresh "$mixed")"
edit_line "$dir/evidence-000003.jsonl" 2 '/^{"v":2,/{"v":1,/'
run "$dir"
expect "lower v" 1 "evidence-000003.jsonl:2:" "v is 1, lower than v 2 of the previous line"

# A version 2 line after a version 3 line: the check line after the discovery line set to v 2,
# which version 2 also allows for its kind and state.
dir="$(fresh "$v3")"
edit_line "$dir/$f7" 1 '/^{"v":3,/{"v":2,/'
run "$dir"
expect "v 2 after v 3" 1 "$f7:1:" "v is 2, lower than v 3 of the previous line"

# A version 3 line after a version 4 line: the approval line after the draft line set to v 3, which
# version 3 also allows for its kind and state.
dir="$(fresh "$v4")"
edit_line "$dir/$f8" 2 '/^{"v":4,/{"v":3,/'
run "$dir"
expect "v 3 after v 4" 1 "$f8:2:" "v is 3, lower than v 4 of the previous line"

# A kind of no version.
dir="$(fresh)"
edit_line "$dir/$f2" 3 '/"kind":"refusal"/"kind":"bogus"/'
run "$dir"
expect "unknown kind" 1 "$f2:3:" "unknown kind bogus"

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
