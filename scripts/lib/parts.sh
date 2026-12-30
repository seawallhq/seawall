# shellcheck shell=bash
# The parts of a divided run of scripts/check.sh, for that script and for scripts/check-parts.sh. ci.yml runs each part
# in a job of its own. Without SEAWALL_CHECK_PART, check.sh runs every step and does not read this file.
#
# The Rust tests are the longest step, so three parts share them. Each of the three builds the tests of the whole
# workspace, because "-p" gives outside crates other features. crates/xtask/src/test_run.rs says which part runs the
# tests of which crate. helper-build comes first in each part that compiles the gateway, which embeds its output.
#
# check_parts is the list of the parts.
check_parts="tests-1 tests-2 tests-3 shell lint"

# in_a_part <step>: whether some part has the step.
in_a_part() {
  local one
  for one in $check_parts; do
    [[ " $(steps_of "$one") " != *" $1 "* ]] || return 0
  done
  return 1
}

# steps_of <part>: the steps of a part, in the order of check.sh. The tool check and the step plan are in every part and
# not in this list.
steps_of() {
  case "$1" in
    tests-1 | tests-2) echo "helper-build test" ;;
    tests-3) echo "helper-build test test-faults test-ranges" ;;
    shell) echo "specs shell-tests web" ;;
    lint) echo "helper-sums-untracked gitleaks docs fmt helper-build clippy deny shellcheck cli-check feature-leak" ;;
    *) return 1 ;;
  esac
}
