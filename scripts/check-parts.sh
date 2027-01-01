#!/usr/bin/env bash
# Says whether the job check of .github/workflows/ci.yml passes, which is a required check. The jobs before it run
# scripts/check.sh, on a pull request and in the merge queue one part of its steps each (scripts/lib/parts.sh).
#
# Usage: scripts/check-parts.sh <folder>
#
# The folder has the record of each part, in a folder with the name check-part-<part> (check.sh describes the two
# files). EVENT_NAME is the event of the workflow, and NEEDS the JSON of the needs context, with the jobs pass and parts.
#
# The check passes in three cases:
#   *  Every part passed, on the commit of HEAD. Each part has a record with exactly its steps. Each Rust test that a
#      part left out for another one ran in that part, and no test ran twice. A selected run can leave steps and tests
#      out, and its records say so. In the merge queue, no part can be a selected run.
#   *  In the merge queue, the job pass found the pass of the pull request on the tree of HEAD, and no part ran.
#   *  In another event, such as the daily run or a push to main, the one job that runs every step passed.
# Everything else fails: a part that failed, was cancelled, was skipped or did not run, a record that is missing or has
# another form, and a missing value.
#
# The three parts with Rust tests each build the whole workspace and list every test of it. So a test that one part
# loses is still in the lists of the two others.
#
# The parts ran code of the pull request, so a record can hold any text. This script prints a name of a record only when
# it has the form of a crate, a program or a test.
#
# When every part ran every step and every test, the line "check-parts.sh: every step ran" comes before the last line.
# The last line is "check-parts.sh: PASS <sha>" or "check-parts.sh: FAIL".
set -uo pipefail
export LC_ALL=C

fail() {
  echo "check-parts.sh: $1"
  echo "check-parts.sh: FAIL"
  exit 1
}

if [ "$#" -ne 1 ]; then
  echo "usage: check-parts.sh <folder>" >&2
  exit 2
fi
records=$1
root="$(cd "$(dirname "$0")/.." && pwd)" || fail "the repository is not found"
# shellcheck source=scripts/lib/parts.sh
. "$root/scripts/lib/parts.sh" || fail "scripts/lib/parts.sh cannot be read"
sha="$(git -C "$root" rev-parse HEAD)" || fail "the commit of HEAD cannot be read"
tree="$(git -C "$root" rev-parse 'HEAD^{tree}')" || fail "the tree of HEAD cannot be read"
event="${EVENT_NAME:-}"
[ -n "$event" ] || fail "EVENT_NAME is not set"

pass() {
  echo "check-parts.sh: PASS $sha"
  exit 0
}

# result_of <job>: the result that GitHub gives the job.
result_of() {
  jq -er --arg job "$1" '.[$job].result | select(IN("success", "failure", "cancelled", "skipped", "abandoned"))' \
    <<<"${NEEDS:-}" 2>/dev/null || echo unknown
}
pass_job="$(result_of pass)"
parts_job="$(result_of parts)"

# Only the merge queue looks for a pass.
if [ "$event" = merge_group ]; then
  [ "$pass_job" = success ] || fail "the result of the job pass is $pass_job, not success"
  found="$(jq -r '.pass.outputs.run // ""' <<<"$NEEDS")" || fail "the output of the job pass cannot be read"
  if [ -n "$found" ]; then
    [[ "$found" =~ ^whole\ run\ [0-9]+\ on\ ([0-9a-f]{40})$ ]] && [ "${BASH_REMATCH[1]}" = "$tree" ] ||
      fail "the pass of the pull request is not one on the tree $tree"
    [ "$parts_job" = skipped ] || fail "the parts ran next to a pass, their result is $parts_job"
    echo "check-parts.sh: takes the pass of the $found"
    pass
  fi
else
  [ "$pass_job" = skipped ] || fail "the result of the job pass is $pass_job, not skipped"
fi

[ "$parts_job" = success ] || fail "the result of the parts is $parts_job, not success"
case "$event" in
  pull_request | merge_group) ;;
  *)
    echo "check-parts.sh: one job ran every step"
    pass
    ;;
esac

# is_record <file>: a regular file of a size that a record can have.
is_record() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(wc -c <"$1")" -le 8000000 ]
}

every=true
# The parts that have a list of tests, and the parts whose step test the change left out.
tested=()
untested=" "
for part in $check_parts; do
  folder="$records/check-part-$part"
  is_record "$folder/steps" ||
    fail "the part $part has no record of its steps. GitHub keeps a record for 7 days: rerun all jobs, not only the failed ones"
  lines=()
  # The last read of a file without a line end fails, and that line then counts too.
  while IFS= read -r line || [ -n "$line" ]; do
    lines+=("$line")
    [ "${#lines[@]}" -le 100 ] || break
  done 2>/dev/null <"$folder/steps"
  [ "${lines[0]:-}" = "check.sh part $part" ] || fail "the record of the part $part is not one of this part"
  [ "${lines[1]:-}" = "commit $sha" ] || fail "the part $part did not run on the commit $sha"
  part_every=true
  case "${lines[2]:-}" in
    "size everything") ;;
    "size selected")
      [ "$event" != merge_group ] || fail "the part $part selected its steps, but the merge queue runs everything"
      part_every="" every=""
      ;;
    *) fail "the record of the part $part has no size" ;;
  esac
  at=3
  has_tests=""
  for step in $(steps_of "$part"); do
    case "${lines[$at]:-}" in
      "ran $step")
        [ "$step" != test ] || has_tests=true
        ;;
      "left-out $step")
        [ -z "$part_every" ] || fail "the part $part ran everything, but left out the step $step"
        [ "$step" != test ] || untested+="$part "
        ;;
      *) fail "the part $part did not run the step $step in its place" ;;
    esac
    at=$((at + 1))
  done
  [ "${lines[$at]:-}" = complete ] && [ "${#lines[@]}" -eq $((at + 1)) ] ||
    fail "the record of the part $part has other lines than its steps"
  if [ -n "$has_tests" ]; then
    is_record "$folder/tests" && [ -s "$folder/tests" ] || fail "the part $part has no list of its tests"
    tested+=("part=$part" "every=$part_every" "$folder/tests")
  fi
done

# Every line is "<crate> <program> <test>" for a test that ran, with a tab between the fields. A fourth field says why
# the part did not run the test: another part has it, or the change cannot affect it. awk reads the assignments between
# the files in their order.
if [ "${#tested[@]}" -gt 0 ]; then
  awk -F '\t' -v untested="$untested" '
    function report(text) {
      if (++reports <= 20) print "check-parts.sh: " text
    }
    NF < 3 || NF > 4 || $1 !~ /^[A-Za-z0-9_-]+$/ || $2 !~ /^[A-Za-z0-9_-]+$/ || $3 !~ /^[A-Za-z0-9_:]+$/ ||
      (NF == 4 && $4 !~ /^(left-out|tests-[0-9])$/) {
      report("the part " part " has a line of another form in its list of tests")
      next
    }
    {
      test = $1 " " $2 " " $3
      if (NF == 4 && $4 != "left-out") {
        expected[test "\t" $4] = 1
        next
      }
      if (NF == 4 && every != "") report("the part " part " ran everything, but left out " test)
      if (NF == 3) ran++
      if (++count[test] == 2) report(test " is in the lists of two parts, or twice in one")
      owned[test "\t" part] = 1
    }
    END {
      for (key in expected) {
        split(key, fields, "\t")
        if (!(key in owned) && index(untested, " " fields[2] " ") == 0)
          report(fields[1] " did not run in the part " fields[2])
      }
      if (reports > 20) print "check-parts.sh: " reports - 20 " more tests"
      print "check-parts.sh: " ran + 0 " Rust tests ran, each in one part"
      exit reports > 0
    }' "${tested[@]}" || fail "the lists of the Rust tests do not fit together"
fi

[ -z "$every" ] || echo "check-parts.sh: every step ran"
pass
