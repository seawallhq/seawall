#!/usr/bin/env bash
# Tests the way of the programs from the job programs of integration.yml to a leg: scripts/range-programs.sh, which says
# what is missing and when the downloads end, and the two action files of .github/actions/range-programs with the job
# that uploads. A stand-in follows the steps of the actions, because GitHub alone runs them. The check of the
# programs themselves has its tests in crates/xtask/src/programs.rs, and what a leg does with the result in
# test_check_integration.sh.
# shellcheck disable=SC2016 # The expressions in single quotes are those of the scripts and of the workflow.
set -uo pipefail
shopt -s extglob

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
tmp="$(mktemp -d "${TMPDIR:-/tmp}/range-programs-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT
script="$root/scripts/range-programs.sh"
workflow="$root/.github/workflows/integration.yml"
action="$root/.github/actions/range-programs/action.yml"
looks="$root/.github/actions/range-programs/looks/action.yml"
export SEAWALL_PROGRAMS_PAUSE=0
failures=0
# check <name> <got> <want>
check() {
  if [ "$2" = "$3" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1: got '$2', want '$3'"
    failures=$((failures + 1))
  fi
}
look() { "$script" look "$tmp/in" "$1"; }
# state: which of the files for the leg are there.
state() {
  local file out=""
  for file in arrived ended; do [ ! -e "$tmp/in/$file" ] || out+=" $file"; done
  echo "$out"
}

# Fault: a leg goes on when only a part of its programs is there, or the look asks for a set that it has.
check "the first look asks for every set" "$(look runner,host)" "pattern=range-programs-@(runner|host)"
: >"$tmp/in/runner.list"
check "a later look asks for the missing set only" "$(look runner,host)" "pattern=range-programs-@(host)"
check "a missing set leaves the leg waiting" "$(state)" ""
: >"$tmp/in/host.list"
check "no look after the last set" "$(look runner,host)" "pattern="
check "every set lets the leg go on" "$(state)" " arrived"
"$script" end "$tmp/in" runner,host 2>/dev/null
check "the end after every set" "$(state)" " arrived ended"
rm -rf "$tmp/in"
look runner >/dev/null
: >"$tmp/in/stop"
check "no look after the end of the leg" "$(look runner)" "pattern="
check "the end of the leg is no arrival" "$(state)" ""
check "the end without a set names it" "$("$script" end "$tmp/in" runner,machines 2>&1)" \
  "range-programs.sh: these sets did not come: runner|machines"
check "the end without a set is no arrival" "$(state)" " ended"
for bad in "" "runner host" "runner,"; do
  "$script" look "$tmp/in" "$bad" >/dev/null 2>&1
  check "the sets '$bad' are a usage error" "$?" 2
done
rm -rf "$tmp/in"

# The steps of the actions. The stand-in for GitHub counts the looks that both files make, with the artifacts of the job
# programs there from a given look on.
steps_in_looks="$(grep -c '^      run: scripts/range-programs.sh look "$FOLDER" "$SETS" >>"$GITHUB_OUTPUT"$' "$looks")"
calls="$(grep -c '^    - uses: ./.github/actions/range-programs/looks$' "$action")"
total=$((steps_in_looks * calls))
downloads="$(grep -c '^      uses: actions/download-artifact@' "$looks")"
check "a download after each look" "$downloads" "$steps_in_looks"
check "no other step" "$(grep -c '^    - ' "$looks")" "$((2 * steps_in_looks))"
for number in $(seq 1 "$steps_in_looks"); do
  check "the download $number has the pattern of its look" "$(grep -cF "look-$number.outputs.pattern" "$looks")" 2
done
# upload <set>: what the job programs leaves. The name of the artifact comes from the workflow.
name="$(sed -n 's/^          name: \(range-programs-.*\)$/\1/p' "$workflow")"
# follow <sets> <first look with the artifacts, or never> <the sets that are uploaded>: the looks until none is needed.
follow() {
  local at=0 pattern set artifact
  rm -rf "$tmp/in"
  while [ "$at" -lt "$total" ]; do
    at=$((at + 1))
    pattern="$(look "$1")" || return 1
    pattern=${pattern#pattern=}
    [ -n "$pattern" ] || break
    { [ "$2" != never ] && [ "$at" -ge "$2" ]; } || continue
    for set in $3; do
      artifact=${name/'${{ matrix.set }}'/$set}
      # shellcheck disable=SC2053 # The right side is a pattern.
      if [[ $artifact == $pattern ]]; then : >"$tmp/in/$set.list"; fi
    done
  done
  "$script" end "$tmp/in" "$1" 2>/dev/null
  echo "$at$(state)"
}
check "programs of an earlier attempt come at once" "$(follow runner,host 1 "runner host machines")" "2 arrived ended"
check "a leg gets no set of another leg" "$([ ! -e "$tmp/in/machines.list" ] && echo none)" none
check "programs that come late" "$(follow runner,machines 20 "runner host machines")" "21 arrived ended"
check "programs that come after the last but one look" "$(follow runner "$total" runner)" "$total arrived ended"
check "a set that is never built" "$(follow runner,host 3 runner)" "$total ended"

# The waits. Fault: the download ends before a slow build does, or after the leg gave up.
pause="$(sed -n 's/^ *pause=${SEAWALL_PROGRAMS_PAUSE:-\([0-9]*\)}$/\1/p' "$script")"
wait="$(sed -n 's/^programs_wait=\([0-9]*\)$/\1/p' "$root/scripts/check-integration.sh")"
window=$((total * pause))
if [ "$window" -ge 900 ] && [ "$window" -lt "$wait" ]; then
  echo "ok: the looks take $window seconds, and the leg waits $wait"
else
  echo "FAIL: the looks take $window seconds, and the leg waits $wait"
  failures=$((failures + 1))
fi

# What keeps an artifact of another run, or another right, out.
code="$(cat "$action" "$looks" | grep -v '^ *#')"
check "no token, run or repository for the download" "$(grep -cE 'github-token|run-id|repository|artifact-ids|digest-mismatch|secrets|continue-on-error' <<<"$code")" 0
pins="$(cat "$looks" "$root/.github/workflows/ci.yml" | sed -n 's/^ *uses: \(actions\/download-artifact@.*\)$/\1/p' | sort -u | wc -l | tr -d ' ')"
check "one version of the download everywhere" "$pins" 1
# job <name>: the lines of a job of the workflow.
job() { awk -v job="  $1:" '/^  [a-z]/ { on = ($0 == job) } on' "$workflow"; }
check "no rights of its own for the job programs or a leg" "$({ job programs; job range; } | grep -cE '^ *(permissions|actions|contents|id-token):')" 0
check "the leg takes no earlier look at the job programs" "$(job range | grep -c '^    needs: plan$')" 1
check "the job programs is not allowed to fail" "$(job programs | grep -c continue-on-error)" 0
for line in '        background: true' '        uses: ./.github/actions/range-programs' '          sets: ${{ matrix.programs }}'; do
  check "a leg has the line '$line'" "$(job range | grep -cxF -- "$line")" 1
done
for name in passed integration; do
  check "the job $name waits for the job programs" "$(job "$name" | grep -cE '^    needs: \[plan, programs, range')" 1
done
check "the job passed needs the programs" "$(job passed | grep -cF 'needs.programs.result == (needs.plan.outputs.builds')" 1

if [ "$failures" -ne 0 ]; then
  echo "test_range_programs.sh: $failures case(s) failed"
  exit 1
fi
echo "test_range_programs.sh: all cases passed"
