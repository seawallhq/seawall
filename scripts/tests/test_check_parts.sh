#!/usr/bin/env bash
# Tests a divided run: the parts of scripts/check.sh, scripts/check-parts.sh, which judges them, and the jobs of ci.yml.
# The faults it finds: a step or a Rust test runs in no part or in two, and the required check "check" passes without
# one of them.
# The real check.sh, check-parts.sh and xtask run in a temporary repository. A stand-in cargo starts the runner of
# check.sh on stand-in test binaries of a crate of each part. The other tools are stand-ins that return at once.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
# The run that starts this test can have these set.
unset SEAWALL_CHECK_ALL SEAWALL_CHECK_SELECT SEAWALL_CHECK_COMPILE_ONLY SEAWALL_CHECK_FRESH SEAWALL_CHECK_PART \
  SEAWALL_CHECK_RECORD SEAWALL_ZIG CI PLAN
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

work="$(mktemp -d "${TMPDIR:-/tmp}/check-parts.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
XTASK="$(cd "$root" && cargo build --locked -q -p xtask --message-format=json-render-diagnostics |
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')" || exit 1
RAN="$work/ran"
# The order of cargo fetch and the shell test.
CALLS="$work/calls"
export XTASK RAN CALLS

bin="$work/bin"
mkdir "$bin"
for tool in gitleaks shellcheck cargo-deny npm chrome; do
  printf '#!/usr/bin/env bash\necho 1.0\n' >"$bin/$tool"
done
# The tool check also asks node for the path of Chrome.
cat >"$bin/node" <<'EOF'
#!/usr/bin/env bash
[ "$1" = --version ] && echo 1.0 || echo "$(dirname "$0")/chrome"
EOF
printf '#!/usr/bin/env bash\necho "everystate 0.4.14"\n' >"$bin/everystate"
printf '#!/usr/bin/env bash\necho "host: stand-in"\n' >"$bin/rustc"
# PLAN is the output of check-plan. A test run starts the binary of each crate, or of the gateway alone with a feature.
cat >"$bin/cargo" <<'EOF'
#!/usr/bin/env bash
runner=()
if [ "$1" = --config ]; then
  list="${2#target.stand-in.runner=[}"
  IFS=, read -r -a runner <<<"$(printf '%s' "${list%]}" | tr -d "'")"
  shift 2
fi
case " $* " in
  *" --version "*) echo 1.0 ;;
  *" metadata "*) echo '{"workspace_root":"/","packages":[]}' ;;
  *" check-plan "*) printf '%s\n' "${PLAN:-}" "plan complete" ;;
  *" fetch "*) echo "cargo $*" >>"$CALLS" ;;
  *" build "*) printf '{"executable":"%s"}\n' "$XTASK" ;;
  *" test "*)
    crates="checks gateway helper protocol"
    export FEATURE=""
    case " $* " in
      *" --features "*) crates=gateway FEATURE="$(printf '%s' "$*" | sed 's/.*\(test-[a-z]*\).*/\1/')" ;;
    esac
    for crate in $crates; do
      CARGO_PKG_NAME="$crate" "${runner[@]}" "$(dirname "$0")/tests-0123456789abcdef" || exit 1
    done
    ;;
esac
EOF
# It writes "<crate> <feature> <test>" to RAN for each test that it runs.
cat >"$bin/tests-0123456789abcdef" <<'EOF'
#!/usr/bin/env bash
tests=(one a::two)
[ -z "$FEATURE" ] || tests+=("of_${FEATURE//-/_}")
if [ "${1:-}" = --list ]; then
  printf '%s: test\n' "${tests[@]}"
  exit 0
fi
for name in "${tests[@]}"; do
  case " $* " in
    *" --skip $name "*) ;;
    *) echo "$CARGO_PKG_NAME ${FEATURE:-normal} $name" >>"$RAN" ;;
  esac
done
EOF
chmod +x "$bin"/*

repo="$work/repo"
git init -q -b main "$repo" && cd "$repo" || exit 1
mkdir -p scripts/tests scripts/lib specs web
cp "$root/scripts/check.sh" "$root/scripts/check-parts.sh" scripts/
cp "$root/scripts/lib/crates.sh" "$root/scripts/lib/parts.sh" scripts/lib/
printf 'raise SystemExit(0)\n' >scripts/check_docs.py
printf '[workspace]\n' >Cargo.toml
echo '{}' | tee specs/suite.json >web/package.json
: >deny.toml
# A shell test can run check.sh again, so it must not see the variables of the part.
cat >scripts/tests/test_env.sh <<'EOF'
echo "shell test" >>"$CALLS"
! env | grep -E '^SEAWALL_CHECK_(PART|RECORD)='
EOF
git add -A && git commit -qm base && git update-ref refs/remotes/origin/main HEAD || exit 1

# shellcheck source=scripts/lib/parts.sh
. "$root/scripts/lib/parts.sh"

failures=0
fail() {
  echo "FAIL check parts ($name): $1"
  printf '%s\n' "${out:-}" | sed 's/^/  | /'
  failures=$((failures + 1))
}

# run_check [<env assignment>...]: runs check.sh and sets out, status and last.
run_check() {
  status=0
  out="$(env PATH="$bin:$PATH" "$@" bash scripts/check.sh 2>&1)" || status=$?
  last="$(tail -n 1 <<<"$out")"
}
steps() { sed -n 's/^==> //p' <<<"$out" | grep -vxE 'tools|plan'; }

# run_parts <folder> [<env assignment>...]: runs every part, with its record as ci.yml uploads it.
run_parts() {
  local folder=$1 part
  shift
  : >"$RAN"
  : >"$CALLS"
  : >"$work/steps"
  for part in $check_parts; do
    run_check SEAWALL_CHECK_PART="$part" SEAWALL_CHECK_RECORD="$folder/check-part-$part" "$@"
    [ "$status" -eq 0 ] && [ "$last" = "check.sh: PART $part PASS $(git rev-parse HEAD)" ] ||
      fail "the part $part exits $status, its last line is '$last'"
    ! grep -q "every step ran" <<<"$out" || fail "the part $part says that every step ran"
    steps >>"$work/steps"
  done
}

# judge <name> <want> <folder> [<env assignment>...]: runs check-parts.sh for a pull request whose parts passed. <want> is
# every, part for a pass that left something out, or a text of the failure.
passed='{"pass":{"result":"skipped","outputs":{}},"parts":{"result":"success","outputs":{}}}'
judge() {
  name=$1
  local want=$2 folder=$3 end
  shift 3
  status=0
  out="$(env EVENT_NAME=pull_request NEEDS="$passed" "$@" bash scripts/check-parts.sh "$folder" 2>&1)" || status=$?
  end="$(tail -n 2 <<<"$out")"
  case "$want" in
    every)
      [ "$status" -eq 0 ] && [ "$end" = "check-parts.sh: every step ran
check-parts.sh: PASS $(git rev-parse HEAD)" ] || fail "want a pass of every step, exit $status"
      ;;
    part)
      if [ "$status" -ne 0 ] || [ "$(tail -n 1 <<<"$end")" != "check-parts.sh: PASS $(git rev-parse HEAD)" ] ||
        grep -q "every step ran" <<<"$out"; then
        fail "want a pass that left something out, exit $status"
      fi
      ;;
    *)
      if [ "$status" -eq 0 ] || [ "$(tail -n 1 <<<"$end")" != "check-parts.sh: FAIL" ] ||
        ! grep -qF -- "$want" <<<"$out"; then
        fail "want a failure with '$want', exit $status"
      fi
      ! grep -qE "every step ran|: PASS|::" <<<"${out//a::two/}" || fail "the output has a pass or a command of GitHub"
      ;;
  esac
}

# ---------------------------------------------------------------------------------------
# The parts together do what one run does.
name="a run of every step"
: >"$RAN"
run_check SEAWALL_CHECK_SELECT=false
[ "$last" = "check.sh: PASS $(git rev-parse HEAD)" ] || fail "the last line is '$last'"
sort "$RAN" >"$work/ran-once"
steps | sort >"$work/steps-once"
[ "$(wc -l <"$work/ran-once")" -eq 10 ] || fail "the tests are: $(cat "$RAN")"

name="every part"
run_parts "$work/every" SEAWALL_CHECK_SELECT=false
sort "$RAN" | diff "$work/ran-once" - || fail "the parts run other tests than one run"
# helper-build comes before each build of the gateway, and three parts share the tests.
grep -vxE 'helper-build|test' "$work/steps" | sort | diff <(grep -vxE 'helper-build|test' "$work/steps-once") - ||
  fail "the parts run other steps than one run"
for step in helper-build test; do
  grep -qx "$step" "$work/steps" || fail "no part runs the step $step"
done
# test_gateway_sums.sh runs cargo without the network, and in the part shell no step before it gets the packages.
[ "$(cat "$CALLS")" = "cargo fetch --locked
shell test" ] || fail "want one cargo fetch before the shell tests, got: $(cat "$CALLS")"
judge "every part" every "$work/every"
judge "every part, in the merge queue" every "$work/every" EVENT_NAME=merge_group \
  NEEDS='{"pass":{"result":"success","outputs":{"run":""}},"parts":{"result":"success"}}'

# The run of every step above stored a pass. The parts neither took it, as their steps show, nor stored one.
name="the stored pass"
[ "$(find .git/seawall-check -type f | wc -l)" -eq 1 ] || fail "the store has: $(ls -A .git/seawall-check)"
name="an unknown part"
run_check SEAWALL_CHECK_PART=other
[ "$status" -ne 0 ] && [[ "$last" == "check.sh: FAIL parts "* ]] || fail "the last line is '$last'"
name="a part of a run that only compiles"
run_check SEAWALL_CHECK_PART=lint SEAWALL_CHECK_COMPILE_ONLY=true
[ "$status" -ne 0 ] && [[ "$last" == "check.sh: FAIL parts "* ]] || fail "the last line is '$last'"
name="a step without a part"
awk '$0 == "if wants shellcheck; then" { print "wants new-step" } { print }' "$root/scripts/check.sh" >scripts/check.sh
run_check SEAWALL_CHECK_SELECT=false SEAWALL_CHECK_PART=shell
[ "$status" -ne 0 ] && [ "$last" = "check.sh: FAIL parts (no part has the step new-step)" ] || fail "the last line is '$last'"
git checkout -q -- scripts/check.sh || exit 1

# ---------------------------------------------------------------------------------------
# A selected run: two test programs and some steps.
plan="$(printf 'program gateway\nprogram checks\nrun test: a reason\nskip deny: a reason\nskip web: a reason\nskip test-faults: a reason')"
echo changed >changed && git add -A && git commit -qm change || exit 1
name="a selected run"
run_parts "$work/selected" PLAN="$plan" SEAWALL_CHECK_SELECT=true
[ "$(sort "$RAN")" = "$(printf '%s\n' "checks normal a::two" "checks normal one" "gateway normal a::two" \
  "gateway normal one" "gateway test-ranges of_test_ranges")" ] || fail "the tests are: $(cat "$RAN")"
judge "a selected run" part "$work/selected"
queue='{"pass":{"result":"success","outputs":{"run":""}},"parts":{"result":"success"}}'
judge "a selected run in the merge queue" "the merge queue runs everything" "$work/selected" EVENT_NAME=merge_group \
  NEEDS="$queue"
# Without any Rust test, no part has a list.
run_parts "$work/no-tests" SEAWALL_CHECK_SELECT=true \
  PLAN="$(for step in helper-build clippy test test-faults test-ranges; do echo "skip $step: a reason"; done)"
judge "a selected run without a Rust test" part "$work/no-tests"
run_parts "$work/every" SEAWALL_CHECK_SELECT=false
# Each part asks for the size itself, so the answers can differ after an error.
rm -rf "$work/mixed" && cp -R "$work/every" "$work/mixed" && rm -rf "$work/mixed/check-part-tests-1" &&
  cp -R "$work/no-tests/check-part-tests-1" "$work/mixed/" || exit 1
judge "one part selects and leaves out its tests" part "$work/mixed"

# ---------------------------------------------------------------------------------------
# A part that did not do its work. broken <name> <want> <command>...: the command runs in a copy of the records.
broken() {
  local title=$1 want=$2
  shift 2
  rm -rf "$work/broken" && cp -R "$work/every" "$work/broken" || exit 1
  (cd "$work/broken" && "$@") || exit 1
  judge "$title" "$want" "$work/broken"
}
# change <file> <sed script>
change() { sed "$2" "$1" >"$1.new" && mv "$1.new" "$1"; }
tab="$(printf '\t')"
for part in $check_parts; do
  broken "no record of $part" "the part $part has no record of its steps" rm -r "check-part-$part"
done
broken "a record that is a link" "the part lint has no record of its steps" ln -sf /etc/hosts check-part-lint/steps
broken "the record of another part" "the record of the part tests-2 is not one of this part" \
  cp check-part-tests-1/steps check-part-tests-2/steps
broken "a record of another commit" "the part shell did not run on the commit" \
  change check-part-shell/steps "s/^commit .*/commit $(git rev-parse HEAD^)/"
broken "a record without a size" "the record of the part lint has no size" change check-part-lint/steps '/^size/d'
broken "a step that is missing" "the part lint did not run the step clippy" change check-part-lint/steps '/^ran clippy$/d'
broken "a step more" "has other lines than its steps" change check-part-shell/steps 's/^complete$/ran clippy/'
broken "a record that was cut off" "has other lines than its steps" change check-part-shell/steps '/^complete$/d'
broken "a step that everything left out" "left out the step deny" change check-part-lint/steps 's/^ran deny$/left-out deny/'
broken "no list of tests" "the part tests-3 has no list of its tests" rm check-part-tests-3/tests
broken "an empty list of tests" "the part tests-1 has no list of its tests" eval ': >check-part-tests-1/tests'
broken "a test that is lost" "gateway tests one did not run in the part tests-1" \
  change check-part-tests-1/tests "/^gateway${tab}tests${tab}one$/d"
broken "a test that two parts run" "helper tests one is in the lists of two parts" \
  change check-part-tests-1/tests "s/^\\(helper${tab}tests${tab}one\\)${tab}tests-3$/\\1/"
broken "a test that everything left out" "ran everything, but left out checks tests one" \
  change check-part-tests-2/tests "s/^checks${tab}tests${tab}one$/&${tab}left-out/"
broken "a line with a command of GitHub" "the part tests-2 has a line of another form" \
  change check-part-tests-2/tests "1s/.*/::set-output name=every::yes/"
broken "a test with a command of GitHub" "the part tests-2 has a line of another form" \
  change check-part-tests-2/tests "1s/.*/checks${tab}tests${tab}%0A::error::x/"

# ---------------------------------------------------------------------------------------
# The results of the jobs. needs <pass result> <parts result> [<pass of the pull request>]
needs() { printf '{"pass":{"result":"%s","outputs":{"run":"%s"}},"parts":{"result":"%s"}}' "$1" "${3:-}" "$2"; }
for result in failure cancelled skipped abandoned "" other; do
  judge "parts with the result '$result'" "the result of the parts is" "$work/every" NEEDS="$(needs skipped "$result")"
  judge "parts of a daily run with the result '$result'" "the result of the parts is" "$work/every" \
    EVENT_NAME=schedule NEEDS="$(needs skipped "$result")"
done
judge "no results" "the result of the job pass is unknown" "$work/every" NEEDS=
judge "no event" "EVENT_NAME is not set" "$work/every" EVENT_NAME=
judge "no parts" "the result of the parts is unknown" "$work/every" NEEDS='{"pass":{"result":"skipped"}}'
judge "a daily run" part "$work/none" EVENT_NAME=schedule
judge "a push to main" part "$work/none" EVENT_NAME=push
judge "a pull request without a record" "rerun all jobs, not only the failed ones" "$work/none"
whole="whole run 7 on $(git rev-parse 'HEAD^{tree}')"
judge "the pass of the pull request" part "$work/none" EVENT_NAME=merge_group NEEDS="$(needs success skipped "$whole")"
judge "a pass on another tree" "the pass of the pull request is not one on the tree" "$work/none" EVENT_NAME=merge_group \
  NEEDS="$(needs success skipped "whole run 7 on $(git rev-parse 'HEAD^{commit}')")"
judge "a pass outside the merge queue" "the result of the job pass is success, not skipped" "$work/none" \
  NEEDS="$(needs success skipped "$whole")"
judge "parts next to a pass" "the parts ran next to a pass" "$work/every" EVENT_NAME=merge_group \
  NEEDS="$(needs success failure "$whole")"
judge "a search for the pass that failed" "the result of the job pass is failure" "$work/every" EVENT_NAME=merge_group \
  NEEDS="$(needs failure skipped)"
judge "no pass and no parts" "the result of the parts is skipped" "$work/none" EVENT_NAME=merge_group \
  NEEDS="$(needs success skipped)"

# ---------------------------------------------------------------------------------------
# The jobs of ci.yml, without the comments.
ci="$(grep -vE '^ *#' "$root/.github/workflows/ci.yml")"
out=""
job() { awk -v start="  $1:" '$0 == start { on = 1; next } /^  [a-z]/ { on = 0 } on' <<<"$ci"; }
# has <job> <whole line>
has() {
  name="ci.yml, $1"
  grep -qxF -- "$2" <<<"$(job "$1")" || fail "there is no line '$2'"
}
divided="github.event_name == 'pull_request' || github.event_name == 'merge_group'"
list="\"${check_parts// /\", \"}\""
has parts "        part: \${{ fromJSON(($divided) && '[$list]' || '[\"all\"]') }}"
has parts "    name: check (\${{ matrix.part }})"
has parts "    needs: pass"
has parts "    if: \${{ !cancelled() && !failure() && needs.pass.outputs.run == '' }}"
has parts "          SEAWALL_CHECK_PART: \${{ matrix.part != 'all' && matrix.part || '' }}"
has parts "          SEAWALL_CHECK_RECORD: \${{ runner.temp }}/check-part"
has parts "          path: \${{ runner.temp }}/check-part/"
has parts "          name: check-part-\${{ matrix.part }}"
has parts "          overwrite: true"
# A rerun of the failed jobs needs the records of the parts that passed before.
has parts "          retention-days: 7"
has parts "      SCCACHE_GHA_RW_MODE: \${{ github.event_name == 'merge_group' && 'READ_ONLY' || 'READ_WRITE' }}"
# The steps that not every part has, each with its condition. A step that is left out by mistake can leave no other trace.
name="the steps of ci.yml with a condition"
conditions="$(job parts | awk '
  /^      - / { step = $0; sub(/^ *- (name: )?/, "", step) }
  /^        if: / { print step ": " substr($0, 13) }')"
want="$(
  cat <<'EOF'
Install cargo-deny: matrix.part == 'all' || matrix.part == 'lint'
Install gitleaks: matrix.part == 'all' || matrix.part == 'shell' || matrix.part == 'lint'
Install shellcheck: matrix.part == 'all' || matrix.part == 'shell' || matrix.part == 'lint'
Install everystate: matrix.part == 'all' || matrix.part == 'shell'
Install Node.js: matrix.part == 'all' || matrix.part == 'shell'
Install zig: matrix.part == 'all' || matrix.part == 'lint'
Check the signatures of the npm packages: matrix.part == 'all' || matrix.part == 'shell'
Choose the size of the check: github.event_name == 'pull_request'
Upload the record of the part: matrix.part != 'all'
Show the lines of tests and of the product: ${{ !cancelled() && github.event_name == 'pull_request' && matrix.part == 'lint' }}
EOF
)"
[ "$conditions" = "$want" ] || fail "they are:
$conditions"
# The signatures are checked in the part that runs the packages.
[ "$(for part in $check_parts; do [[ " $(steps_of "$part") " != *" web "* ]] || echo "$part"; done)" = shell ] ||
  fail "the step web is not in the part shell alone"
# GitHub takes a skipped required check as passed.
has check "    if: always()"
has check "    needs: [pass, parts]"
has check "          NEEDS: \${{ toJSON(needs) }}"
has check "          EVENT_NAME: \${{ github.event_name }}"
has check "          pattern: check-part-*"
has check "        if: needs.parts.result == 'success' && ($divided)"
has whole "    needs: check"
has whole "    if: \${{ !cancelled() && github.event_name == 'pull_request' && needs.check.result == 'success' && needs.check.outputs.every == 'yes' }}"
name="ci.yml"
[ "$(grep -cE '^    name: check$|^  check:$' <<<"$ci")" -eq 1 ] || fail "not exactly one job has the name check"
! grep -q continue-on-error <<<"$(job check)" || fail "the job check can hide a failure"
[ "$(grep -c continue-on-error <<<"$(job parts)")" -eq 2 ] || fail "the job parts can hide a failure"
# step_script <job> <step name>: the commands of the step.
step_script() {
  job "$1" | awk -v name="      - name: $2" '
    /^      - / { step = ($0 == name); run = 0; next }
    step && run && /^          / { print substr($0, 11) }
    step && $0 == "        run: |" { run = 1 }'
}

# The step of the job check that judges, as GitHub runs it. Only its output "every" makes the job whole start.
step_script check "Judge the parts" >"$work/judge.sh"
# output_of <folder> <want exit: 0 or 1> <want output>
output_of() {
  mkdir -p "$work/temp" && rm -rf "$work/temp/parts" && cp -R "$1" "$work/temp/parts" || exit 1
  : >"$work/output"
  status=0
  out="$(env RUNNER_TEMP="$work/temp" GITHUB_OUTPUT="$work/output" EVENT_NAME=pull_request NEEDS="$passed" \
    bash --noprofile --norc -eo pipefail "$work/judge.sh" 2>&1)" || status=$?
  [ "$((status > 0))" -eq "$2" ] && [ "$(cat "$work/output")" = "$3" ] ||
    fail "exit $status, the output is '$(cat "$work/output")', want '$3'"
}
name="the step that judges, every part"
output_of "$work/every" 0 "$(printf 'every=yes\ntree=%s' "$(git rev-parse 'HEAD^{tree}')")"
name="the step that judges, a selected run"
output_of "$work/selected" 0 ""
name="the step that judges, a test in two parts"
broken "a test that two parts run" "is in the lists of two parts" cp check-part-tests-1/tests check-part-tests-2/tests
name="the step that judges, a broken record"
output_of "$work/broken" 1 ""

# The step that runs check.sh takes only the last line that belongs to its part.
step_script parts "Run scripts/check.sh" >"$work/run.sh"
mkdir -p "$work/stand-in/scripts"
# shellcheck disable=SC2016 # $LAST is the one of the stand-in.
printf '#!/usr/bin/env bash\necho "$LAST"\n' >"$work/stand-in/scripts/check.sh"
chmod +x "$work/stand-in/scripts/check.sh"
printf '#!/usr/bin/env bash\n' >"$bin/sccache" && chmod +x "$bin/sccache"
while IFS='|' read -r want part compile end; do
  name="the last line '$end' of the part '$part', compile only '$compile'"
  status=0
  out="$(cd "$work/stand-in" && env PATH="$bin:$PATH" RUNNER_TEMP="$work/temp" LAST="$end" SEAWALL_CHECK_PART="$part" \
    SEAWALL_CHECK_COMPILE_ONLY="$compile" bash --noprofile --norc -eo pipefail "$work/run.sh" 2>&1)" || status=$?
  [ "$((status > 0))" -eq "$want" ] || fail "exit $status"
done <<'EOF'
0|lint|false|check.sh: PART lint PASS 1234
1|lint|false|check.sh: PART shell PASS 1234
1|lint|false|check.sh: PASS 1234
1|lint|false|check.sh: PART lint PASS 1234-dirty
0||false|check.sh: PASS 1234
1||false|check.sh: PART lint PASS 1234
1||false|check.sh: COMPILED 1234
0||true|check.sh: COMPILED 1234
1||true|check.sh: PASS 1234
EOF

[ "$failures" -eq 0 ] || exit 1
echo "test_check_parts: ok"
