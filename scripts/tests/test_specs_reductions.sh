#!/usr/bin/env bash
# Tests that a VIEW or a SYMMETRY of specs/ hides no fault (specs/README.md, "What the model checker compares"), and
# that specs/suite.json has every config. The faults it finds: a view without a value that a step or an invariant reads,
# a symmetry where the plans differ, and a config that no run checks.
# Each guard of the specs is turned off in turn. For a view, the run must reach every state that differs in a value that
# counts. For a symmetry, the verdict must be the same with and without it. The models of the views are smaller than those
# of the suite, so that this takes seconds.
#
# check.sh runs this test when one of these changes: specs/
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/specs-reductions.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
cp "$root"/specs/* "$work/" && cd "$work" || exit 1

failures=0
fail() {
  echo "FAIL specs reductions: $1"
  failures=$((failures + 1))
}

for cfg in *.cfg; do
  want=1
  [[ $cfg != *.conform.cfg ]] || want=0
  [ "$(jq --arg cfg "$cfg" '[.checks[] | select(.cfg == $cfg)] | length' suite.json)" = "$want" ] ||
    fail "$cfg is not $want time(s) in suite.json"
  grep -q '^SYMMETRY' "$cfg" || continue
  spec="${cfg%%.*}.tla"
  # CHOOSE takes the same plan each time, so a step with it can treat one plan in another way. A config names the plans,
  # and the spec cannot. This removes the comments, but not one that has a * inside or that goes over several lines.
  ! sed -E 's/\\\*.*//; s/\(\*[^*]*\*+\)//g' "$spec" | grep -n CHOOSE || fail "$cfg has a symmetry, and $spec has a CHOOSE"
  grep -qE '^ *Replayed = \{\}$' "$cfg" || fail "$cfg has a symmetry, and its plans differ in Replayed"
  ! grep -qE '^ *(PROPERTY|PROPERTIES|CHECK_LIVENESS)' "$cfg" || fail "$cfg has a symmetry and a temporal property"
done

# verdict <config> <spec>: the exit status of the check, the invariant that it violates, and the states that it compared.
verdict() {
  local rc=0
  everystate -deadlock -config "$1" "$2" >"$1.log" 2>&1 || rc=$?
  states="$(sed -n 's/.* states generated, \([0-9]*\) distinct states found.*/\1/p' "$1.log" | tail -n 1)"
  got="$rc$(sed -n 's/^Error: Invariant \([A-Za-z]*\) is violated.*/ \1/p' "$1.log" | head -n 1)"
}

# same <main config> <line of the reduction> <sed script for a smaller model> <guard>...
same() {
  local main=$1 line=$2 smaller=$3 guard with with_states
  shift 3
  grep -q "^$line\$" "$main.cfg" || { fail "$main.cfg has no line '$line'"; return; }
  for guard in "$@"; do
    sed -E "$smaller; s/^( *$guard = )TRUE\$/\1FALSE/" "$main.cfg" >"with.cfg"
    grep -v "^$line\$" with.cfg >without.cfg
    verdict with.cfg "${main%%.*}.tla"
    with=$got with_states=$states
    verdict without.cfg "${main%%.*}.tla"
    if [ "$with" != "$got" ] || [[ ! $got =~ ^12\ [A-Za-z]+$ ]]; then
      fail "$main, $guard off: exit $with with '$line', exit $got without it"
      tail -n 15 with.cfg.log
    fi
    echo "$main, $guard off: exit $got, $with_states states with '$line', $states without it"
  done
}

# exact <main config> <sed script for a smaller model> <guard>...: with each guard off, goes through every state without
# the view, and counts the distinct values of View together with those of the invariants. A run with the view must compare
# as many states. When it compares fewer, two states with the same view had different next steps or another verdict, so a
# value is missing in View. An invariant that prints gives the values, because it runs once for each state.
exact() {
  local main=$1 smaller=$2 guard reads bound want
  shift 2
  grep -q '^VIEW View$' "$main.cfg" || { fail "$main.cfg has no view"; return; }
  reads="$(sed -n 's/^INVARIANT *//p' "$main.cfg" | paste -sd , -)"
  bound="$(sed -n 's/^CONSTRAINT *//p' "$main.cfg")"
  cat >whole.tla <<EOF
---- MODULE whole ----
EXTENDS $main, Sequences, TLC
PrintView == ${bound:-TRUE} => PrintT("view " \\o ToString(<<View, $reads>>))
====
EOF
  for guard in "$@"; do
    # Without the invariants, no run stops at a violation.
    sed -E "$smaller; s/^( *$guard = )TRUE\$/\1FALSE/; /^INVARIANT/d" "$main.cfg" >with.cfg
    verdict with.cfg "$main.tla"
    { grep -v '^VIEW' with.cfg && echo "INVARIANT PrintView"; } >whole.cfg
    everystate -deadlock -config whole.cfg whole.tla >whole.log 2>&1 || fail "$main, $guard off: $(tail -n 3 whole.log)"
    want="$(grep '^"*view ' whole.log | LC_ALL=C sort -u | wc -l | tr -d ' ')"
    [ "$got" = 0 ] && [ "$want" -gt 1 ] && [ "$states" = "$want" ] ||
      fail "$main, $guard off: a run with the view compares $states states, and there are $want"
    echo "$main, $guard off: $states of $want states"
  done
}
guards() { sed -n 's/^ *\([A-Za-z]*\) = TRUE$/\1/p' "$1.cfg"; }
plans='s/^( *Slots = ).*/\1{1}/; s/^( *MaxClock = ).*/\12/'
lines='s/^( *MaxLines = ).*/\14/'
# shellcheck disable=SC2046 # One word for each guard.
exact SignedPlans "$plans" none $(guards SignedPlans | grep -vx CheckSignature)
# Without the check of the signature, the adversary has far more messages, so one key is enough.
exact SignedPlans "$plans; s/^( *Enrolled = ).*/\1{k1}/" CheckSignature
# shellcheck disable=SC2046
exact Record "$lines" none $(guards Record)

# A fault that reads the list of revoked keys from the last approval, although the guard is on. Approve comes before Revoke,
# so the check goes on from a state with an old list. The view must keep gwRevoked, or it hides this fault.
cp SignedPlans.tla right.tla
sed 's/IF ReadRevokedEachApprove THEN revoked ELSE gwRevoked IN/IF gwRevoked = {} THEN revoked ELSE gwRevoked IN/' right.tla |
  awk '/: Revoke\(k\)$/ { revoke = $0; next } { print } /: Approve\(b, k\)$/ { print revoke }' >SignedPlans.tla
[ "$(diff right.tla SignedPlans.tla | grep -c '^>')" = 2 ] || fail "SignedPlans.tla has no place for the old list"
exact SignedPlans "$plans" none
sed -E "$plans" SignedPlans.cfg >with.cfg
verdict with.cfg SignedPlans.tla
[ "$got" = "12 RevokedKeyStops" ] || fail "SignedPlans with an old list: exit $got"
mv right.tla SignedPlans.tla
# The guards of FixFlow.Settle whose bug this config can find. With another one, or with none, it goes through millions of
# states. The suite does that once.
same FixFlow.Settle "SYMMETRY Sym" '' SaveBeforeStep MapUnknown RefuseUsed Exclusive StopTimersFirst SettleAlone

[ "$failures" -eq 0 ] || exit 1
echo "test_specs_reductions: ok"
