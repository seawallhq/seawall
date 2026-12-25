# shellcheck shell=bash
# The shared part of test_record_conform.sh and test_signed_plans_conform.sh: conform_start, which reads the bounds
# of the conform step of scripts/check-integration.sh and makes the temporary folder, conform, which checks one
# trace with everystate, and conform_end.

# conform_start: sets $me, $tmp, $failures and the bounds, in the repository root. Without everystate, the test skips
# only when the specs step of scripts/check.sh skipped (SEAWALL_SPECS_SKIPPED=1), so that check.sh reports the tool
# skip. Otherwise it fails.
conform_start() {
  me="$(basename "$0")"
  if ! command -v everystate >/dev/null 2>&1; then
    if [ "${SEAWALL_SPECS_SKIPPED:-}" = 1 ]; then
      echo "$me: SKIP: everystate is not installed"
      exit 0
    fi
    echo "$me: everystate is required (docs/dependencies.md)"
    exit 1
  fi
  hidden_record="$(bound conform_hidden_record)"
  hidden_fixflow="$(bound conform_hidden_fixflow)"
  hidden_signedplans="$(bound conform_hidden_signedplans)"
  if [ -z "$hidden_record" ] || [ -z "$hidden_fixflow" ] || [ -z "$hidden_signedplans" ]; then
    echo "$me: no conform bounds in scripts/check-integration.sh"
    exit 1
  fi
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/conform-test.XXXXXX")" || exit 1
  trap 'rm -rf "$tmp"' EXIT
  failures=0
}

# bound <name>: the bound in the script, so that the two cannot drift apart.
bound() {
  sed -n "s/^$1=\([0-9][0-9]*\)$/\1/p" scripts/check-integration.sh
}

fail() {
  echo "FAIL: $*"
  failures=$((failures + 1))
}

# conform <spec> <trace> <want exit>
conform() {
  local spec=$1 trace=$2 want=$3 hidden rc=0 name
  name="$(basename "$(dirname "$trace")")/$(basename "$trace")"
  case $spec in
    Record) hidden=$hidden_record ;;
    FixFlow) hidden=$hidden_fixflow ;;
    *) hidden=$hidden_signedplans ;;
  esac
  everystate conform -config "specs/$spec.conform.cfg" -hidden "$hidden" -trace "$trace" \
    "specs/$spec.tla" >"$tmp/conform.log" 2>&1 || rc=$?
  if [ "$rc" != "$want" ]; then
    fail "$spec $name: exit $rc (want $want)"
    sed 's/^/  /' "$tmp/conform.log" | tail -n 20
    return
  fi
  echo "ok: $spec $name exits $want"
}

# conform_end: the last line, and exit 1 after a failure.
conform_end() {
  if [ "$failures" -ne 0 ]; then
    echo "$me: $failures case(s) failed"
    exit 1
  fi
  echo "$me: all cases passed"
}
