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
# step <text>: the step of a look with this line.
step() {
  awk -v text="      $1" 'function end() { if (on) printf "%s", step; step = ""; on = 0 }
    /^    - / { end() } $0 == text { on = 1 } { step = step $0 "\n" } END { end() }' "$looks"
}
downloads="$(grep -c '^      uses: actions/download-artifact@' "$looks")"
check "a download after each look" "$downloads" "$steps_in_looks"
check "no other step" "$(grep -c '^    - ' "$looks")" "$((3 * steps_in_looks))"
for number in $(seq 1 "$steps_in_looks"); do
  check "the download $number has the pattern of its look" "$(grep -cF "look-$number.outputs.pattern" "$looks")" 2
  check "the download $number can fail" \
    "$(step "id: download-$number" | grep -cxE "      (if: steps.look-$number.outputs.pattern != ''|continue-on-error: true|uses: actions/download-artifact@.*)")" 3
  check "what the failed download left goes, $number" \
    "$(step "if: steps.download-$number.outcome == 'failure'" | sed -n 's/^      run: //p')" 'scripts/range-programs.sh drop "$FOLDER" "$SETS"'
done
# upload <set>: what the job programs leaves. The name of the artifact comes from the workflow.
name="$(sed -n 's/^          name: \(range-programs-.*\)$/\1/p' "$workflow")"
# follow <sets> <first look with the artifacts, or never> <the sets that are uploaded> [<look>]: the looks until none is
# needed. The download of the last argument is cut off after the list of its first set, and the steps of the action
# say what follows.
follow() {
  local at=0 pattern set artifact number came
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
      [[ $artifact == $pattern ]] || continue
      came=whole
      [ "$at" != "${4:-}" ] || came="cut"
      echo "$came" >"$tmp/in/$set.list"
      [ "$came" = whole ] || break
    done
    if [ "$at" = "${4:-}" ]; then
      number=$(((at - 1) % steps_in_looks + 1))
      grep -qx '      continue-on-error: true' <<<"$(step "if: steps.look-$number.outputs.pattern != ''")" || break
      (cd "$root" && FOLDER="$tmp/in" SETS="$1" bash -c \
        "$(step "if: steps.download-$number.outcome == 'failure'" | sed -n 's/^      run: //p')") || break
    fi
  done
  "$script" end "$tmp/in" "$1" 2>/dev/null
  echo "$at$(state)"
}
check "programs of an earlier attempt come at once" "$(follow runner,host 1 "runner host machines")" "2 arrived ended"
check "a leg gets no set of another leg" "$([ ! -e "$tmp/in/machines.list" ] && echo none)" none
check "programs that come late" "$(follow runner,machines 20 "runner host machines")" "21 arrived ended"
check "programs that come after the last but one look" "$(follow runner "$total" runner)" "$total arrived ended"
# Fault: one failed download ends the looks, or a later look takes what it left for a set.
check "a look whose download failed, then a good one" "$(follow runner,host 3 "runner host" 3)" "5 arrived ended"
check "no list of the failed download is left" "$(cat "$tmp/in/runner.list" "$tmp/in/host.list" 2>&1 | tr '\n' ' ')" "whole whole "
# Fault: the leg has ended, and the downloads go on after a failed one.
rm -rf "$tmp/in"
look runner >/dev/null
: >"$tmp/in/stop"
"$script" drop "$tmp/in" runner
check "a failed download keeps the end of the leg" "$(look runner)" "pattern="
check "a set that is never built" "$(follow runner,host 3 runner)" "$total ended"

# The waits. Faults: the download ends while the job programs can still pass, although that job waited 10 minutes for a
# free runner. The leg gives up before the download does, or reaches its own time limit first and says nothing. Each look
# can take 3 seconds beside its pause, and the machines of a leg 15 minutes.
pause="$(sed -n 's/^ *pause=${SEAWALL_PROGRAMS_PAUSE:-\([0-9]*\)}$/\1/p' "$script")"
wait="$(sed -n 's/^programs_wait=\([0-9]*\)$/\1/p' "$root/scripts/check-integration.sh")"
window=$((total * pause))
# job <name>: the lines of a job of the workflow.
job() { awk -v job="  $1:" '/^  [a-z]/ { on = ($0 == job) } on' "$workflow"; }
build="$(job programs | sed -n 's/^    timeout-minutes: \([0-9]*\)$/\1/p')"
# The minutes of a leg with cases. The last 4 are for its record.
leg="$(sed -n 's/^ .*pair\.pair.*, minutes: \([0-9]*\)}\]$/\1/p' "$root/scripts/check-integration.sh")"
limits="the job programs has $build minutes, the looks take $window seconds, the leg waits $wait and has $leg minutes"
if [ "$window" -ge $(((build + 10) * 60)) ] && [ "$wait" -gt $((window + total * 3)) ] &&
  [ $((wait + 900)) -le $(((leg - 4) * 60)) ]; then
  echo "ok: $limits"
else
  echo "FAIL: $limits"
  failures=$((failures + 1))
fi

# What keeps an artifact of another run, or another right, out.
code="$(cat "$action" "$looks" | grep -v '^ *#')"
check "no token, run or repository for the download" "$(grep -cE 'github-token|run-id|repository|artifact-ids|digest-mismatch|secrets' <<<"$code")" 0
check "only a download can fail" "$(grep -c continue-on-error <<<"$code")" "$downloads"
pins="$(cat "$looks" "$root/.github/workflows/ci.yml" | sed -n 's/^ *uses: \(actions\/download-artifact@.*\)$/\1/p' | sort -u | wc -l | tr -d ' ')"
check "one version of the download everywhere" "$pins" 1
check "no rights of its own for the job programs or a leg" "$({ job programs; job range; } | grep -cE '^ *(permissions|actions|contents|id-token):')" 0
check "the leg takes no earlier look at the job programs" "$(job range | grep -c '^    needs: plan$')" 1
check "the job programs is not allowed to fail" "$(job programs | grep -c continue-on-error)" 0
for line in '        background: true' '        uses: ./.github/actions/range-programs' '          sets: ${{ matrix.programs }}'; do
  check "a leg has the line '$line'" "$(job range | grep -cxF -- "$line")" 1
done
# Fault: a step that failed ends the action without a word, and the leg waits for its whole limit.
check "the action says the end also after a failed step" \
  "$(grep -A1 -xF '    - name: Say that no program comes any more' "$action" | tail -n 1)" "      if: always()"
check "the end is the last step of the action" "$(grep -E '^    - ' "$action" | tail -n 1)" "    - name: Say that no program comes any more"
# Fault: a download that hangs holds the leg until its time limit. The step after the script ends it, by its id.
check "the download has the id programs" "$(job range | grep -A1 -xF '      - name: Download the programs of the leg' | tail -n 1)" "        id: programs"
check "the step after the script ends the download" \
  "$(job range | awk '/^      - / { if (on) print; on = ($0 == "      - name: Run scripts/check-integration.sh") }')" \
  "      - name: End the download of the programs"
check "it names the download" "$(job range | grep -A1 -xF '      - name: End the download of the programs' | tail -n 1)" "        cancel: programs"
for name in passed integration; do
  check "the job $name waits for the job programs" "$(job "$name" | grep -cE '^    needs: \[plan, programs, range')" 1
done
check "the job passed needs the programs" "$(job passed | grep -cF 'needs.programs.result == (needs.plan.outputs.builds')" 1

if [ "$failures" -ne 0 ]; then
  echo "test_range_programs.sh: $failures case(s) failed"
  exit 1
fi
echo "test_range_programs.sh: all cases passed"
