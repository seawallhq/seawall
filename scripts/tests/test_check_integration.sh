#!/usr/bin/env bash
# Tests scripts/check-integration.sh in a temporary repository with stub range/up.sh and
# range/down.sh and a stub cargo first on PATH, which record their calls, so it builds nothing and
# starts no virtual machine. Step 1: a change of Markdown files, docs/ or .claude/ only is light
# and calls no stub; any other change, a rename of a heavy file to a light path, an all-zero base,
# an unknown base and a missing base are heavy. Step 2: every heavy case first calls cargo run
# --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl from the repository root,
# then the domain suite of seawall-range-test on <dir>/domain, then helper-build with up.sh --fetch next to it, then
# up.sh with the release builds next to it, then the one call of the built seawall-range-test with --export <dir>/fixes-record and
# --out <dir>/signed-plans-record, then the conform step: the cargo run of record-trace and a stub
# everystate conform for each trace of the record, then the cargo run of record-trace
# --signed-plans and a stub everystate conform of its trace against SignedPlans.tla, then down.sh.
# A failing helper-test prints "FAIL aarch64", calls no range stub and keeps <dir>/logs/ and
# <dir>/fixes-record/. A failed range-test call calls down.sh and no conform, and prints the last
# lines of the console log of a variant, <machine>.<variant>.console, which the stub down.sh writes
# to <dir>/logs/ as the real one copies it there. A conform that does not conform fails as conform
# and calls down.sh, and so do a signed-plans trace that does not conform and a missing
# signed-plans trace. A missing or other everystate fails setup and calls nothing, a failed up.sh
# calls no other stub, and an existing <dir>/run/ or <dir>/domain/run/ calls neither cargo nor a stub.
# The builds: each waits until up.sh has begun, and up.sh until they have, so a row fails when one comes after the
# other. A failed build is "FAIL build", and a build that still runs is stopped after a failed start and a signal.
# helper-build waits until up.sh --fetch has begun. A failed download does not fail the run, and one that still runs is
# stopped after a failed helper-build. A list of cases decides the machines, the builds and whether conform runs.
# A failing domain suite prints "FAIL domain <case>" and the logs of <dir>/domain/logs/, and calls no
# range stub. Each part runs its own steps only. SEAWALL_INTEGRATION_DISTRIBUTIONS goes to
# up.sh and to the range-test call as --distribution, and a bad value fails setup and calls nothing. A run folder that this run did
# not make is never touched, whenever it appears, and a signal during up.sh calls down.sh only when
# up.sh leaves <dir>/run/. A domain suite that writes no log prints none of an earlier run. An
# <dir>/fixes-record/ and an <dir>/signed-plans-record/ of an earlier run are removed before
# up.sh. The light and heavy cases run once more with GIT_DIR set to another repository, as inside
# a git hook.
# Then come a table for --result, one row for each way in which the legs or the plan can end, and one for --plan,
# in a repository of its own with an origin, a stand-in gh and a stand-in xtask. The rules of the real xtask have their
# tests in crates/xtask/src/range_plan.rs. Together, the legs of a plan run every case once on each distribution, and a
# table of the script that has a case in no leg or in two fails the plan and the result. A small table runs the step of
# ci.yml that asks --plan for the size of a job of parts. Last comes a table for --whole-pass, one row for
# each condition of the pass that the merge queue takes.
# shellcheck disable=SC2016 # The variables in single quotes are those of jq and of the stand-ins.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# shellcheck source=/dev/null
. "$root/scripts/lib/git-env.sh"
# A pre-push hook sets GIT_DIR and other variables that point at this repository.
clear_git_repo_env || exit 1
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-integration-test.XXXXXX")" || exit 1
trap 'rm -rf "$tmp"' EXIT

work="$tmp/work"
git init -q -b main "$work" || exit 1
# The stand-in cargo puts the range test there.
echo /target >>"$work/.git/info/exclude"
mkdir -p "$work/scripts/lib" "$work/range/domain" "$work/docs" "$work/.claude" "$work/src"
cp "$root/scripts/check-integration.sh" "$work/scripts/check-integration.sh"
cp "$root/scripts/lib/git-env.sh" "$work/scripts/lib/git-env.sh"
# As the real ones, up.sh makes <dir>/run/, removes it when it fails, and down.sh removes it. The stub
# makes it with claim_run of the real up.sh, which refuses an existing one and writes the owner.
# STUB_TERM=<exit> makes up.sh send TERM to the script that called it and end with that exit code.
# STUB_LEFT=1 makes a failed one leave <dir>/run/, as when a second signal ends its cleanup.
# STUB_OTHER=up-machines makes the run folder of another range appear just before it.
sed -n '/^claim_run() {$/,/^}$/p' "$root/range/up.sh" >"$work/range/claim_run.sh"
if [ "$(tail -n 1 "$work/range/claim_run.sh")" != '}' ]; then
  echo "FAIL: range/up.sh has no function claim_run"
  exit 1
fi
cat >"$work/range/up.sh" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = --fetch ]; then
  shift
  echo "fetch $*" >"$STUB_CALLS.fetch"
  echo "output of a download"
  echo "$$" >"$STUB_CALLS.fetch-pid"
  : >"$STUB_CALLS.fetch-began"
  . "$STUB_WAIT"
  case "${STUB_FETCH:-}" in
    slow | signals) wait_for "$STUB_CALLS.builds-began" ;;
  esac
  [ "${STUB_FETCH:-}" != signals ] || kill -TERM "$PPID"
  case "${STUB_FETCH:-}" in
    runs | signals) for _ in $(seq 1 300); do sleep 0.1; done ;;
  esac
  : >"$STUB_CALLS.fetch-ended"
  [ "${STUB_FETCH:-}" != fails ] || exit 1
  exit 0
fi
echo "up $*" >>"$STUB_CALLS"
[ -e "$STUB_CALLS.fetch-ended" ] || { echo "up.sh runs next to its download, or the download never ended" >&2; exit 1; }
[ "${SEAWALL_RANGE_HELPER:-}" = "$PWD/target/helper/seawall-helper-x86_64" ] || { echo "up.sh would build the helper" >&2; exit 1; }
: >"$STUB_CALLS.up-began"
. "$STUB_WAIT"
# With the programs of other jobs, no build runs. STUB_PROGRAMS says how their download ends, after up.sh: arrives, or
# ends without them, STUB_PROGRAMS_AFTER seconds later, 1 without it.
if [ -z "${SEAWALL_INTEGRATION_PROGRAMS:-}" ]; then
  wait_for "$STUB_CALLS.builds-began"
elif [ -n "${STUB_PROGRAMS:-}" ]; then
  (sleep "${STUB_PROGRAMS_AFTER:-1}"; [ "$STUB_PROGRAMS" != arrives ] || : >"$SEAWALL_INTEGRATION_PROGRAMS_DIR/arrived"; : >"$SEAWALL_INTEGRATION_PROGRAMS_DIR/ended") >/dev/null 2>&1 &
fi
run=$SEAWALL_RANGE_DIR/run
if [ "${STUB_OTHER:-}" = up-machines ]; then
  mkdir -p "$run"
  echo other >"$run/owner"
  echo machines >"$run/compose.env"
fi
die() { echo "up.sh: $*" >&2; exit 1; }
. "$(dirname "$0")/claim_run.sh"
mkdir -p "$SEAWALL_RANGE_DIR"
claim_run
[ -z "${STUB_TERM:-}" ] || kill -TERM "$PPID"
if [ "${STUB_FAIL:-}" = up ] || [ "${STUB_TERM:-0}" != 0 ]; then
  [ -n "${STUB_LEFT:-}" ] || rm -rf "$run"
  exit 1
fi
echo "$PPID" >"$STUB_CALLS.up-ended.new" && mv "$STUB_CALLS.up-ended.new" "$STUB_CALLS.up-ended"
EOF
# wait_for <file>: waits until the file is there, and fails after 10 seconds.
cat >"$tmp/wait.sh" <<'EOF'
wait_for() {
  local tries=200
  while [ ! -e "$1" ]; do
    [ "$tries" -gt 0 ] || { echo "stub: $1 never came" >&2; exit 1; }
    tries=$((tries - 1))
    sleep 0.05
  done
}
EOF
# STUB_CONSOLE=<name> makes the stub down.sh write the console log <dir>/logs/<name>, as the real
# one copies the console logs of the run, those of a variant start among them, to <dir>/logs/.
# It also writes whether the process of a build stub still runs.
cat >"$work/range/down.sh" <<'EOF'
#!/usr/bin/env bash
echo "down $*" >>"$STUB_CALLS"
if [ -f "$STUB_CALLS.build-pid" ] && kill -0 "$(cat "$STUB_CALLS.build-pid")" 2>/dev/null; then
  : >"$STUB_CALLS.build-at-down"
fi
if [ -n "${STUB_CONSOLE:-}" ]; then
  mkdir -p "$SEAWALL_RANGE_DIR/logs" && echo "console of $STUB_CONSOLE" >"$SEAWALL_RANGE_DIR/logs/$STUB_CONSOLE"
fi
[ "${STUB_FAIL:-}" != down ] || exit 1
rm -rf "$SEAWALL_RANGE_DIR/run"
EOF
# STUB_FAIL_DOMAIN_DOWN=1 fails the domain one, which then keeps <dir>/domain/run/.
cat >"$work/range/domain/down.sh" <<'EOF'
#!/usr/bin/env bash
echo "domain-down $*" >>"$STUB_CALLS"
[ -z "${STUB_FAIL_DOMAIN_DOWN:-}" ] || exit 1
rm -rf "$1/run"
EOF
chmod +x "$work/range/up.sh" "$work/range/down.sh" "$work/range/domain/down.sh"
# The cargo of the helper-test and the range-test steps, first on PATH. STUB_FAIL=cargo fails the
# helper-test, and STUB_FAIL=range-test the call of seawall-range-test.
mkdir -p "$tmp/bin"
# The builds in the background write their calls to a log of their own, because up.sh runs at the same time. The
# range test, which comes after them, copies that log into the main one. STUB_FAIL=helper-build and STUB_FAIL=build
# fail the two builds, STUB_FAIL=programs only the call --build of the range test, and STUB_FAIL=take the check of the
# programs of other jobs. STUB_BUILD=runs makes the build go on until a signal ends it, STUB_BUILD=ignores until KILL
# does, and STUB_BUILD=signals makes it send TERM to the script after up.sh has ended, and go on. STUB_FETCH=fails fails
# up.sh --fetch, and STUB_FETCH=runs makes it go on until a signal ends it. STUB_FETCH=slow makes it wait for the start
# of the builds, and STUB_FETCH=signals makes it then send TERM to the script and go on.
# The build of the range test makes a stand-in of it, which calls this one with the word range-test.
# As with the real cargo, CARGO_TARGET_DIR names the build folder, else CARGO_BUILD_TARGET_DIR, else it is target/.
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
call="cargo $*"
[ "$1" != range-test ] || call=$*
case "$*" in
  "build --locked --release "* | "range-test --build "*)
    echo "$call in $PWD" >>"$STUB_CALLS.builds"
    echo "output of a build"
    echo "$$" >"$STUB_CALLS.build-pid"
    [ "${STUB_BUILD:-}" != ignores ] || trap '' TERM
    : >"$STUB_CALLS.builds-began"
    . "$STUB_WAIT"
    wait_for "$STUB_CALLS.up-began"
    if [ "${STUB_BUILD:-}" = signals ]; then
      wait_for "$STUB_CALLS.up-ended"
      kill -TERM "$(cat "$STUB_CALLS.up-ended")"
    fi
    if [ -n "${STUB_BUILD:-}" ]; then
      for _ in $(seq 1 300); do sleep 0.1; done
    fi
    [ "${STUB_FAIL:-}" != build ] || exit 1
    case "${STUB_FAIL:-}:$*" in programs:"range-test --build "*) exit 1 ;; esac
    case "$*" in
      "range-test --build "*) mkdir -p "$3/bin" ;;
      *" -p range-test")
        release=${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-$PWD/target}}/release
        mkdir -p "$release"
        printf '#!/usr/bin/env bash\nexec cargo range-test "$@"\n' >"$release/seawall-range-test"
        chmod +x "$release/seawall-range-test"
        ;;
    esac
    exit 0
    ;;
  "range-test --run "*) [ ! -e "$STUB_CALLS.builds" ] || cat "$STUB_CALLS.builds" >>"$STUB_CALLS" ;;
  *"-- range-programs take "*)
    [ -e "$8/arrived" ] || { echo "stub: the programs are taken before they came" >&2; exit 1; }
    if [ "${STUB_FAIL:-}" != take ]; then
      mkdir -p "$9/bin"
      printf '#!/usr/bin/env bash\nexec cargo range-test "$@"\n' >"$9/bin/seawall-range-test"
      printf '#!/usr/bin/env bash\nexec cargo record-trace "$@"\n' >"$9/bin/seawall-record-trace"
      chmod +x "$9/bin/seawall-range-test" "$9/bin/seawall-record-trace"
    fi
    ;;
  *"-- helper-build")
    . "$STUB_WAIT"
    wait_for "$STUB_CALLS.fetch-began"
    ;;
esac
echo "$call in $PWD" >>"$STUB_CALLS"
# leave <folder> <line>: a run folder of another range, or of a killed range test, with its compose.env.
leave() {
  mkdir -p "$1/run" && printf '%s\n' "$2" >"$1/run/compose.env"
}
# STUB_OTHER=<step>-<folder> makes the run folder of another range appear during a step. STUB_DOMAIN is
# what the domain suite does: pass, fail, silent (no log and no last line), or left, foreign or untold (it fails and
# leaves <dir>/domain/run/ with the token of this run, with another one, or with none).
case "${STUB_OTHER:-}:$*" in
  aarch64-domain:*helper-test*) leave "$SEAWALL_RANGE_DIR/domain" "SEAWALL_DOMAIN_OWNER=other" ;;
  domain-machines:*"--suite domain"*) leave "$SEAWALL_RANGE_DIR" "machines" ;;
esac
case "$*" in
  *"--suite domain"*)
    echo "ok lookup-resolve"
    if [ "${STUB_DOMAIN:-}" != silent ]; then
      mkdir -p "$SEAWALL_RANGE_DIR/domain/logs"
      echo "log of tool" >"$SEAWALL_RANGE_DIR/domain/logs/tool.log"
    fi
    failed_case=lookup-capture
    case "${STUB_DOMAIN:-pass}" in
      pass)
        echo "seawall-range-test: PASS domain"
        exit 0
        ;;
      silent) exit 101 ;;
      left) leave "$SEAWALL_RANGE_DIR/domain" "SEAWALL_DOMAIN_OWNER=$SEAWALL_DOMAIN_OWNER" ;;
      foreign)
        failed_case=up
        leave "$SEAWALL_RANGE_DIR/domain" "SEAWALL_DOMAIN_OWNER=other"
        ;;
      untold)
        failed_case=up
        leave "$SEAWALL_RANGE_DIR/domain" "COMPOSE_PROFILES=lookup"
        ;;
    esac
    echo "seawall-range-test: FAIL domain $failed_case"
    exit 1
    ;;
esac
case "${STUB_FAIL:-}:$*" in
  cargo:*helper-test* | helper-build:*"-- helper-build" | take:*"range-programs take"* | range-test:"range-test --run "*) exit 1 ;;
esac
# The record-trace runs of the conform step write the traces of one plan, or the signed-plans trace,
# into their last argument. STUB_FAIL=signed-trace writes no signed-plans trace.
case "$*" in
  *record-trace*--signed-plans*)
    out="${*: -1}"
    mkdir -p "$out"
    [ "${STUB_FAIL:-}" = signed-trace ] || : >"$out/signed-plans.signedplans.jsonl"
    ;;
  *record-trace*)
    out="${*: -1}"
    mkdir -p "$out" && : >"$out/pa.record.jsonl" && : >"$out/pa.fixflow.jsonl"
    ;;
esac
exit 0
EOF
chmod +x "$tmp/bin/cargo"
# The everystate of the setup check and the conform step. STUB_FAIL=conform makes the trace of
# FixFlow not conform (exit 20), STUB_FAIL=conform-signed the trace of SignedPlans, and
# STUB_FAIL=version gives another version.
cat >"$tmp/bin/everystate" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = --version ]; then
  if [ "${STUB_FAIL:-}" = version ]; then echo "everystate 0.4.13"; else echo "everystate 0.4.14"; fi
  exit 0
fi
echo "everystate $* in $PWD" >>"$STUB_CALLS"
case "${STUB_FAIL:-}:$*" in
  conform:*FixFlow* | conform-signed:*SignedPlans*) exit 20 ;;
esac
exit 0
EOF
chmod +x "$tmp/bin/everystate"
# A PATH with the commands that the script runs before its setup check, and no everystate.
mkdir -p "$tmp/no-everystate"
for tool in bash dirname env git; do
  ln -s "$(command -v "$tool")" "$tmp/no-everystate/$tool" || exit 1
done
ln -s "$tmp/bin/cargo" "$tmp/no-everystate/cargo" || exit 1
echo "readme" >"$work/README.md"
# A file large enough that git's rename detection pairs its old and new paths.
seq 1 50 >"$work/src/keep.rs"
git -C "$work" add -A && git -C "$work" commit -qm base || exit 1
base_sha="$(git -C "$work" rev-parse HEAD)"

other="$tmp/other"
git init -q -b main "$other" && git -C "$other" commit -q --allow-empty -m other || exit 1

failures=0

# change <file>...: a new commit on top of the base that changes each file.
change() {
  git -C "$work" checkout -q --detach "$base_sha" || exit 1
  local f
  for f in "$@"; do
    mkdir -p "$work/$(dirname "$f")"
    echo "changed" >>"$work/$f"
  done
  git -C "$work" add -A && git -C "$work" commit -qm change || exit 1
}

# expect <name> <base> <want exit> <want last line> <want calls> [<env assignment> ...]
expect() {
  local name=$1 base=$2 want_rc=$3 want_last=$4 want_calls=$5
  shift 5
  local out rc=0 calls
  rm -rf "$tmp"/calls* "$work/target"
  : >"$tmp/calls"
  out="$(cd "$work" && env PATH="$tmp/bin:$PATH" STUB_CALLS="$tmp/calls" STUB_WAIT="$tmp/wait.sh" SEAWALL_RANGE_DIR="$tmp/range-dir" \
    CARGO_TARGET_DIR="" GITHUB_EVENT_NAME="" "$@" bash scripts/check-integration.sh "$base" 2>&1)" || rc=$?
  # The token of the run is another one each time.
  calls="$(sed -E 's/build\.[0-9a-f]{32}/build.TOKEN/g' "$tmp/calls" | tr '\n' ';')"
  if [ -n "$(find "$tmp/range-dir" -maxdepth 1 -name 'build.*' ! -name 'build.other*' 2>/dev/null)" ]; then
    echo "FAIL: $name: a build folder or its log is left"
    failures=$((failures + 1))
    rm -rf "$tmp"/range-dir/build.*
  fi
  printf '%s\n' "$out" >"$tmp/out"
  if [ "$rc" = "$want_rc" ] && [ "$(printf '%s\n' "$out" | tail -n 1)" = "$want_last" ] && [ "$calls" = "$want_calls" ]; then
    echo "ok: $name"
  else
    echo "FAIL: $name: exit $rc (want $want_rc), calls '$calls' (want '$want_calls'), output:"
    printf '%s\n' "$out" | sed 's/^/  /'
    failures=$((failures + 1))
  fi
}

# The repository root as the script's cd gives it, without the doubled / of a TMPDIR that ends in /.
work_root="$(cd "$work" && pwd)" || exit 1
cargo_call="cargo run --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl in $work_root;"
helper_call="cargo run --locked -p xtask -- helper-build in $work_root;"
build_range_test="cargo build --locked --release -p range-test in $work_root;"
build_calls="${build_range_test}range-test --build $tmp/range-dir/build.TOKEN in $work_root;\
cargo build --locked --release -p record-trace in $work_root;"
range_test_call="${build_calls}range-test --run $tmp/range-dir/run --export $tmp/range-dir/fixes-record --out $tmp/range-dir/signed-plans-record --built $tmp/range-dir/build.TOKEN in $work_root"
domain_call="cargo run --release --locked -p range-test -- --suite domain --run $tmp/range-dir/domain in $work_root;"
domain_down="domain-down $tmp/range-dir/domain;"
before_conform="${cargo_call}${domain_call}${helper_call}up ;$range_test_call;"
traces="$tmp/range-dir/traces"
conform_calls="cargo run --locked --release -p record-trace -- $tmp/range-dir/fixes-record $traces in $work_root;\
everystate conform -config specs/Record.conform.cfg -hidden 3 -trace $traces/pa.record.jsonl specs/Record.tla in $work_root;\
everystate conform -config specs/FixFlow.conform.cfg -hidden 12 -trace $traces/pa.fixflow.jsonl specs/FixFlow.tla in $work_root;"
signed_convert="cargo run --locked --release -p record-trace -- --signed-plans $tmp/range-dir/signed-plans-record/signed-plans.jsonl $traces in $work_root;"
signed_conform="everystate conform -config specs/SignedPlans.conform.cfg -hidden 0 -trace $traces/signed-plans.signedplans.jsonl specs/SignedPlans.tla in $work_root;"
after_up="$range_test_call;${conform_calls}${signed_convert}${signed_conform}down ;"
range_calls="${cargo_call}${domain_call}${helper_call}up ;$after_up"

change README.md docs/guide.md
expect "a Markdown-only change is light" "$base_sha" 0 "check-integration.sh: PASS light" ""
change docs/notes.txt
expect "a change under docs/ is light" "$base_sha" 0 "check-integration.sh: PASS light" ""
change .claude/settings.json
expect "a change under .claude/ is light" "$base_sha" 0 "check-integration.sh: PASS light" ""

change src/lib.rs
expect "a .rs change is heavy" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls"
change range/extra.sh
expect "a .sh change is heavy" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls"
change .github/workflows/x.yml README.md
expect "a .yml change next to a Markdown change is heavy" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls"

change README.md
expect "an all-zero base is heavy" 0000000000000000000000000000000000000000 0 "check-integration.sh: PASS range" "$range_calls"
expect "an unknown base is heavy" 1234567890abcdef1234567890abcdef12345678 0 "check-integration.sh: PASS range" "$range_calls"
expect "a missing base is heavy" "" 0 "check-integration.sh: PASS range" "$range_calls"

# rename <from> <to>: a new commit on top of the base that renames one file.
rename() {
  git -C "$work" checkout -q --detach "$base_sha" || exit 1
  mkdir -p "$work/$(dirname "$2")"
  git -C "$work" mv "$1" "$2" && git -C "$work" commit -qm rename || exit 1
}
rename src/keep.rs docs/keep.rs
expect "a rename of a heavy file to docs/ is heavy" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls"
rename src/keep.rs src/keep.md
expect "a rename of a heavy file to *.md is heavy" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls"

change src/lib.rs
expect "a failing range-test call calls down.sh and no conform" "$base_sha" 1 "check-integration.sh: FAIL range-test" \
  "${before_conform}down ;" STUB_FAIL=range-test
expect "a failing range-test call prints the console log of a variant" "$base_sha" 1 \
  "check-integration.sh: FAIL range-test" "${before_conform}down ;" STUB_FAIL=range-test \
  STUB_CONSOLE=debian-planted.dpkg-unreadable.console
variant_log="$tmp/range-dir/logs/debian-planted.dpkg-unreadable.console"
if ! grep -qxF "==> the last 50 lines of $variant_log" "$tmp/out" ||
  ! grep -qxF "console of debian-planted.dpkg-unreadable.console" "$tmp/out"; then
  echo "FAIL: the console log of a variant was not printed:"
  sed 's/^/  /' "$tmp/out"
  failures=$((failures + 1))
fi
expect "a trace that does not conform fails as conform and calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL conform" \
  "${before_conform}${conform_calls}down ;" STUB_FAIL=conform
expect "a signed-plans trace that does not conform fails as conform and calls down.sh" "$base_sha" 1 \
  "check-integration.sh: FAIL conform" "$range_calls" STUB_FAIL=conform-signed
expect "a missing signed-plans trace fails as conform and calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL conform" \
  "${before_conform}${conform_calls}${signed_convert}down ;" STUB_FAIL=signed-trace
expect "another everystate version fails setup and calls nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
  STUB_FAIL=version
expect "a missing everystate fails setup and calls nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
  PATH="$tmp/no-everystate"
expect "a failing up.sh calls no other stub" "$base_sha" 1 "check-integration.sh: FAIL up" "${cargo_call}${domain_call}${helper_call}up ;" STUB_FAIL=up
expect "a failing down.sh fails the check" "$base_sha" 1 "check-integration.sh: FAIL down" "$range_calls" STUB_FAIL=down
rm -rf "$tmp/range-dir/run"
expect "a signal during up.sh that ends well calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}${domain_call}${helper_call}up ;down ;" STUB_TERM=0
expect "a signal during up.sh that cleans up calls no down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}${domain_call}${helper_call}up ;" STUB_TERM=1
expect "a signal that ends the cleanup of up.sh calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}${domain_call}${helper_call}up ;down ;" STUB_TERM=1 STUB_LEFT=1
if [ -e "$tmp/range-dir/run" ]; then
  echo "FAIL: <dir>/run/ stays after an interrupted cleanup of up.sh"
  failures=$((failures + 1))
  rm -rf "$tmp/range-dir/run"
fi

# printed <what> <line>: the output of the last case has the line.
printed() {
  if ! grep -qxF "$2" "$tmp/out"; then
    echo "FAIL: $1 was not printed:"
    sed 's/^/  /' "$tmp/out"
    failures=$((failures + 1))
  fi
}
domain_log="==> the last 50 lines of $tmp/range-dir/domain/logs/tool.log"
expect "a failing domain case starts no virtual machine" "$base_sha" 1 "check-integration.sh: FAIL domain lookup-capture" \
  "${cargo_call}${domain_call}" STUB_DOMAIN=fail
printed "the log of a domain container" "$domain_log"
printed "the log of a domain container" "log of tool"
printed "the output of the domain suite" "ok lookup-resolve"
expect "a domain suite with no last line fails as domain" "$base_sha" 1 "check-integration.sh: FAIL domain" \
  "${cargo_call}${domain_call}" STUB_DOMAIN=silent
if grep -qxF "$domain_log" "$tmp/out"; then
  echo "FAIL: a domain suite that wrote no log printed the log of an earlier one"
  failures=$((failures + 1))
fi
expect "a domain range of this run that is left is stopped" "$base_sha" 1 \
  "check-integration.sh: FAIL domain lookup-capture" "${cargo_call}${domain_call}${domain_down}" STUB_DOMAIN=left
expect "a failing domain down.sh keeps the failed case" "$base_sha" 1 \
  "check-integration.sh: FAIL domain lookup-capture" "${cargo_call}${domain_call}${domain_down}" STUB_DOMAIN=left \
  STUB_FAIL_DOMAIN_DOWN=1
rm -rf "$tmp/range-dir/domain/run"

expect "the part machines runs no domain suite and no aarch64 tests" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;$after_up" SEAWALL_INTEGRATION_PART=machines
expect "another build folder of cargo does not hide the range test" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;$after_up" SEAWALL_INTEGRATION_PART=machines CARGO_BUILD_TARGET_DIR="$tmp/other-target"
expect "the parts aarch64 and machines run no domain suite" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${cargo_call}${helper_call}up ;$after_up" SEAWALL_INTEGRATION_PART=aarch64,machines
expect "the part machines prints no domain log" "$base_sha" 1 "check-integration.sh: FAIL up" "${helper_call}up ;" \
  SEAWALL_INTEGRATION_PART=machines STUB_FAIL=up
if grep -qxF "$domain_log" "$tmp/out"; then
  echo "FAIL: the part machines printed the log of an earlier domain range"
  failures=$((failures + 1))
fi
expect "the part domain runs the domain suite only, without everystate" "$base_sha" 0 "check-integration.sh: PASS range" \
  "$domain_call" SEAWALL_INTEGRATION_PART=domain STUB_FAIL=version
expect "the part all is the default" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls" \
  SEAWALL_INTEGRATION_PART=all
for bad in other '' 'machines,' machines,other domain,domain all,machines; do
  expect "the part '$bad' fails setup and calls nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
    SEAWALL_INTEGRATION_PART="$bad"
done

pair=debian-12,ubuntu-22.04
with_built="--built $tmp/range-dir/build.TOKEN"
# Each replacement is an assignment of its own, with a pattern that has no written "/". Inside double quotes, bash 3.2
# keeps the quote marks of the replacement, and it ends a pattern at a written "/", even between quotes.
only_call=${range_test_call/"$with_built"/"$with_built --distribution $pair"}
only_calls="${helper_call}up --distribution $pair;$only_call;"
only_after="${conform_calls}${signed_convert}${signed_conform}down ;"
for run in first second; do
  expect "the distributions go to up.sh and the range test, $run run" "$base_sha" 0 "check-integration.sh: PASS range" \
    "$only_calls$only_after" SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair
done
expect "a signal during up.sh with distributions calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${helper_call}up --distribution $pair;down ;" SEAWALL_INTEGRATION_PART=machines \
  SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair STUB_TERM=0
for bad in '' 'debian 12' 'debian-12;true' 'debian-12
ubuntu-22.04' 'Debian-12'; do
  expect "the distributions '$bad' fail setup and call nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
    SEAWALL_INTEGRATION_DISTRIBUTIONS="$bad"
done

# The list of the cases. It goes to the build and to the range test, and decides which machines start. Without
# verify-chain, the run writes no record, so it needs no everystate either.
with_run="--run $tmp/range-dir/run"
# The calls of the builds and of the range test for the list, on every distribution.
record_calls=${range_test_call/"$with_run"/"$with_run --cases build,verify-chain"}
record_calls=${record_calls/"build.TOKEN in"/"build.TOKEN --cases build,verify-chain in"}
some_run="range-test --run $tmp/range-dir/run --cases"
expect "a list with the records runs conform" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;$record_calls;$only_after" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=build,verify-chain
expect "a list without the records runs no conform" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;${build_range_test}range-test --build $tmp/range-dir/build.TOKEN --cases build,setup in $work_root;\
$some_run build,setup --built $tmp/range-dir/build.TOKEN in $work_root;down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=build,setup STUB_FAIL=version
# The programs of the job programs. The run builds nothing itself, waits until they are there, has them checked, and
# starts the copies that were checked. Faults: a leg that builds after all, that takes them too early, that goes on
# without them, or that starts the program of its own target folder.
head_sha="$(git -C "$work" rev-parse HEAD)"
got="$tmp/got"
# take_call <sets>: the call that checks them.
take_call() { echo "cargo run --locked -p xtask -- range-programs take $got $tmp/range-dir/build.TOKEN $head_sha 77 $1 in $work_root;"; }
taken_run="$some_run build,verify-chain --export $tmp/range-dir/fixes-record --out $tmp/range-dir/signed-plans-record --built $tmp/range-dir/build.TOKEN in $work_root;"
taken_after=${only_after//cargo run --locked --release -p record-trace -- /cargo record-trace }
for how in there arrives; do
  rm -rf "$got" && mkdir -p "$got" || exit 1
  [ "$how" != there ] || : >"$got/arrived"
  expect "a leg takes the programs of other jobs and builds none, $how" "$base_sha" 0 "check-integration.sh: PASS range" \
    "${helper_call}up ;$(take_call "runner host")${taken_run}$taken_after" \
    SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=build,verify-chain SEAWALL_INTEGRATION_PROGRAMS=runner,host \
    SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" GITHUB_RUN_ID=77 STUB_PROGRAMS="${how#there}"
done
rm -rf "$got" && mkdir -p "$got" && : >"$got/arrived" || exit 1
expect "a leg without the case build takes the range test" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;$(take_call runner)$some_run by-hand,way-in in $work_root;down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=by-hand,way-in SEAWALL_INTEGRATION_PROGRAMS=runner \
  SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" GITHUB_RUN_ID=77 STUB_FAIL=version
expect "programs that the check refuses fail the run" "$base_sha" 1 "check-integration.sh: FAIL build" \
  "${helper_call}up ;$(take_call runner)down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=by-hand,way-in SEAWALL_INTEGRATION_PROGRAMS=runner \
  SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" GITHUB_RUN_ID=77 STUB_FAIL=take
rm -rf "$got" && mkdir -p "$got" || exit 1
expect "programs that never come fail the run" "$base_sha" 1 "check-integration.sh: FAIL build" "${helper_call}up ;down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=by-hand,way-in SEAWALL_INTEGRATION_PROGRAMS=runner \
  SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" GITHUB_RUN_ID=77 STUB_PROGRAMS=ends
if ! grep -q "the programs runner of this run did not come to $got" "$tmp/out"; then
  echo "FAIL: a leg does not say which programs did not come"
  failures=$((failures + 1))
fi
# Fault: a download that hangs, so that neither file comes, holds the leg for ever. The script has a limit of 2 seconds
# here. The stand-in ends the download after 30, so that this test ends without a limit too.
rm -rf "$tmp/hangs" && mkdir -p "$tmp/hangs" || exit 1
sed 's/^programs_wait=[0-9]*$/programs_wait=2/' "$root/scripts/check-integration.sh" >"$work/scripts/check-integration.sh"
expect "a download that hangs fails the run" "$base_sha" 1 "check-integration.sh: FAIL build" "${helper_call}up ;down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=by-hand,way-in SEAWALL_INTEGRATION_PROGRAMS=runner \
  SEAWALL_INTEGRATION_PROGRAMS_DIR="$tmp/hangs" GITHUB_RUN_ID=77 STUB_PROGRAMS=ends STUB_PROGRAMS_AFTER=30
if [ -e "$tmp/hangs/ended" ]; then
  echo "FAIL: a leg waits for a download that hangs, longer than its limit"
  failures=$((failures + 1))
fi
cp "$root/scripts/check-integration.sh" "$work/scripts/check-integration.sh"
for bad in host 'runner,' runner,runner runner,machines,host 'runner host' yes; do
  expect "the sets of programs '$bad' fail setup and call nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
    SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_PROGRAMS="$bad" SEAWALL_INTEGRATION_PROGRAMS_DIR="$got"
done
expect "programs without their folder fail setup and call nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_PROGRAMS=runner
expect "a list without the case build builds the range test only" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;${build_range_test}$some_run by-hand,way-in in $work_root;down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_CASES=by-hand,way-in STUB_FAIL=version
expect "a list of cases of the planted machines starts no other" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up --distribution $pair --planted;${build_range_test}$some_run by-hand,way-in-old --distribution $pair in $work_root;down ;" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair \
  SEAWALL_INTEGRATION_CASES=by-hand,way-in-old STUB_FAIL=version
if [ "$(cat "$tmp/calls.fetch")" != "fetch --distribution $pair --planted" ]; then
  echo "FAIL: the download is not that of the machines that start: $(cat "$tmp/calls.fetch")"
  failures=$((failures + 1))
fi
for bad in '' 'build,' 'build setup' other build,other domain; do
  expect "the cases '$bad' fail setup and call nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
    SEAWALL_INTEGRATION_CASES="$bad"
done

# A leg of a pull request or of the queue has both lists and its programs, because the plan of these events gives them. An
# undivided leg is of another event. Fault: a leg that lost its programs on the way builds them without a word.
for event in pull_request merge_group; do
  for lost in SEAWALL_INTEGRATION_CASES=way-in SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair; do
    expect "a leg of $event with $lost only fails setup and calls nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
      SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_PROGRAMS=runner SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" \
      GITHUB_EVENT_NAME=$event "$lost"
  done
  expect "a leg of $event without its programs fails setup and calls nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
    SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair SEAWALL_INTEGRATION_CASES=way-in \
    SEAWALL_INTEGRATION_PROGRAMS= SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" GITHUB_EVENT_NAME=$event
  expect "the leg domain of $event has no list" "$base_sha" 0 "check-integration.sh: PASS range" "$domain_call" \
    SEAWALL_INTEGRATION_PART=domain GITHUB_EVENT_NAME=$event
  rm -rf "$got" && mkdir -p "$got" && : >"$got/arrived" || exit 1
  expect "a leg of $event with both lists and its programs runs" "$base_sha" 0 "check-integration.sh: PASS range" \
    "${helper_call}up --distribution $pair;$(take_call runner)$some_run way-in --distribution $pair in $work_root;down ;" \
    SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair SEAWALL_INTEGRATION_CASES=way-in \
    SEAWALL_INTEGRATION_PROGRAMS=runner SEAWALL_INTEGRATION_PROGRAMS_DIR="$got" GITHUB_RUN_ID=77 GITHUB_EVENT_NAME=$event
done
expect "an undivided leg of a daily run has no cases" "$base_sha" 0 "check-integration.sh: PASS range" "$only_calls$only_after" \
  SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair GITHUB_EVENT_NAME=schedule

# The builds next to the start of the machines.
machines_only=SEAWALL_INTEGRATION_PART=machines
# build_ended <name> [<yes|no>]: the jobs of the last case, the download and the build, are gone. With the second word,
# it also checks whether the build still ran when down.sh was called.
build_ended() {
  local at_down=no pid
  [ ! -e "$tmp/calls.build-at-down" ] || at_down=yes
  if [ "$at_down" != "${2:-$at_down}" ]; then
    echo "FAIL: $1: the build ran at the call of down.sh: $at_down, want $2"
    failures=$((failures + 1))
  fi
  for pid in "$tmp/calls.fetch-pid" "$tmp/calls.build-pid"; do
    if [ -e "$pid" ] && kill -0 "$(cat "$pid")" 2>/dev/null; then
      echo "FAIL: $1: the job of ${pid##*.} still runs"
      failures=$((failures + 1))
    fi
  done
}
expect "a failed helper-build starts no machine and stops the download" "$base_sha" 1 "check-integration.sh: FAIL build" \
  "$helper_call" $machines_only STUB_FAIL=helper-build STUB_FETCH=runs
build_ended "a failed helper-build"
expect "a failed download leaves the images to up.sh" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;$after_up" $machines_only STUB_FETCH=fails
printed "the output of a failed download" "output of a download"
expect "the builds start before a slow download ends, and up.sh after it" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${helper_call}up ;$after_up" $machines_only STUB_FETCH=slow
expect "a signal during the wait for the download stops both jobs" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "$helper_call" $machines_only STUB_FETCH=signals STUB_BUILD=ignores
if [ ! -e "$tmp/calls.fetch-pid" ] || [ ! -e "$tmp/calls.build-pid" ]; then
  echo "FAIL: the signal during the wait for the download came before both jobs ran"
  failures=$((failures + 1))
fi
build_ended "a signal during the wait for the download"
printed "the output of a download that was stopped" "output of a download"
expect "a failed build of the programs runs no range test" "$base_sha" 1 "check-integration.sh: FAIL build" \
  "${helper_call}up ;down ;" $machines_only STUB_FAIL=programs
expect "a failed build runs no range test" "$base_sha" 1 "check-integration.sh: FAIL build" "${helper_call}up ;down ;" \
  $machines_only STUB_FAIL=build
printed "the output of a failed build" "output of a build"
expect "a failed start stops a build that ignores TERM, after down.sh" "$base_sha" 1 "check-integration.sh: FAIL up" \
  "${helper_call}up ;down ;" $machines_only STUB_FAIL=up STUB_LEFT=1 STUB_BUILD=ignores
build_ended "a failed start" yes
printed "the output of a build that was stopped" "output of a build"
expect "a signal during up.sh stops the build" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${helper_call}up ;" $machines_only STUB_TERM=1 STUB_BUILD=runs
build_ended "a signal during up.sh"
expect "a signal during the wait for the builds stops them" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${helper_call}up ;down ;" $machines_only STUB_BUILD=signals
build_ended "a signal during the wait"

# other_stays <folder> <line>: the run folder of another range is still there, as it was. Then it goes.
other_stays() {
  if [ "$(cat "$1/run/compose.env" 2>/dev/null)" != "$2" ]; then
    echo "FAIL: the run folder $1/run of another range was changed"
    failures=$((failures + 1))
  fi
  rm -rf "${1:?}/run"
}
mkdir -p "$tmp/range-dir/domain/run" && echo other >"$tmp/range-dir/domain/run/compose.env"
expect "the part machines refuses an existing <dir>/domain/run/" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
  SEAWALL_INTEGRATION_PART=machines
other_stays "$tmp/range-dir/domain" other
mkdir -p "$tmp/range-dir/run" && echo other >"$tmp/range-dir/run/compose.env"
expect "the part domain refuses an existing <dir>/run/" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
  SEAWALL_INTEGRATION_PART=domain
other_stays "$tmp/range-dir" other
expect "a domain range that appears during the aarch64 tests fails setup" "$base_sha" 1 "check-integration.sh: FAIL setup" \
  "$cargo_call" STUB_OTHER=aarch64-domain
other_stays "$tmp/range-dir/domain" SEAWALL_DOMAIN_OWNER=other
expect "a machine range that appears during the domain step fails setup" "$base_sha" 1 "check-integration.sh: FAIL setup" \
  "${cargo_call}${domain_call}${helper_call}" STUB_OTHER=domain-machines
other_stays "$tmp/range-dir" machines
mkdir -p "$tmp/range-dir/build.other" && echo other | tee "$tmp/range-dir/build.other/x" >"$tmp/range-dir/build.other.log"
expect "a machine range that appears just before up.sh is not stopped" "$base_sha" 1 "check-integration.sh: FAIL up" \
  "${cargo_call}${domain_call}${helper_call}up ;" STUB_OTHER=up-machines
if [ "$(cat "$tmp/range-dir/build.other/x" "$tmp/range-dir/build.other.log")" != $'other\nother' ]; then
  echo "FAIL: the builds of another run were changed"
  failures=$((failures + 1))
fi
rm -rf "$tmp"/range-dir/build.other*
other_stays "$tmp/range-dir" machines
expect "a domain range with another token is not stopped" "$base_sha" 1 "check-integration.sh: FAIL domain up" \
  "${cargo_call}${domain_call}" STUB_DOMAIN=foreign
other_stays "$tmp/range-dir/domain" SEAWALL_DOMAIN_OWNER=other
expect "a domain range with no token is not stopped" "$base_sha" 1 "check-integration.sh: FAIL domain up" \
  "${cargo_call}${domain_call}" STUB_DOMAIN=untold
other_stays "$tmp/range-dir/domain" COMPOSE_PROFILES=lookup
mkdir -p "$tmp/range-dir/fixes-record" "$tmp/range-dir/signed-plans-record" "$tmp/range-dir/logs" &&
  echo "old" >"$tmp/range-dir/fixes-record/old.jsonl" && echo "old" >"$tmp/range-dir/logs/old.console" &&
  echo "old" >"$tmp/range-dir/signed-plans-record/signed-plans.jsonl"
expect "a failing helper-test fails as aarch64 and calls no range stub" "$base_sha" 1 "check-integration.sh: FAIL aarch64" \
  "$cargo_call" STUB_FAIL=cargo
if [ ! -f "$tmp/range-dir/fixes-record/old.jsonl" ] || [ ! -f "$tmp/range-dir/logs/old.console" ] ||
  [ ! -f "$tmp/range-dir/signed-plans-record/signed-plans.jsonl" ]; then
  echo "FAIL: a failing helper-test changed <dir>/fixes-record/, <dir>/signed-plans-record/ or <dir>/logs/"
  failures=$((failures + 1))
fi
rm -rf "$tmp/range-dir/logs"
expect "an earlier <dir>/fixes-record/ and <dir>/signed-plans-record/ are removed" "$base_sha" 0 \
  "check-integration.sh: PASS range" "$range_calls"
for kept in fixes-record signed-plans-record; do
  if [ -e "$tmp/range-dir/$kept" ]; then
    echo "FAIL: an earlier <dir>/$kept/ was kept"
    failures=$((failures + 1))
  fi
done
mkdir -p "$tmp/range-dir/run/keep" && echo "log" >"$tmp/range-dir/run/keep/x.console"
expect "an existing <dir>/run/ fails setup and calls no stub" "$base_sha" 1 "check-integration.sh: FAIL setup" ""
if [ ! -f "$tmp/range-dir/run/keep/x.console" ]; then
  echo "FAIL: an existing <dir>/run/ was changed"
  failures=$((failures + 1))
fi
rm -rf "$tmp/range-dir/run"

change README.md
expect "light with GIT_DIR set to another repository" "$base_sha" 0 "check-integration.sh: PASS light" "" \
  GIT_DIR="$other/.git" GIT_WORK_TREE="$other"
change src/lib.rs
expect "heavy with GIT_DIR set to another repository" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls" \
  GIT_DIR="$other/.git" GIT_WORK_TREE="$other"

# ---------------------------------------------------------------------------------------
# --result: the job integration, whose result is the required check. The needs context of the workflow comes
# in as JSON.

# table <name>: a table of the script.
table() {
  sed -n "/^$1='/,/'\$/p" "$root/scripts/check-integration.sh" | sed "s/^$1='//; s/'\$//"
}
range_parts="$(table range_parts)"
range_legs="$(table range_legs)"
if [[ $range_legs != "gateway every build "*$'\n'* ]]; then
  echo "FAIL: the table of the legs cannot be read: $range_legs"
  exit 1
fi
divided="$(for pair in newest older; do awk -v pair="$pair" '{ print pair "-" $1 }' <<<"$range_legs"; done | paste -sd , -),aarch64"
undivided=newest,older,aarch64,domain
every_part="$(cut -d ' ' -f 1 <<<"$range_parts" | paste -sd , -)"
if [[ $every_part != build,gateway,*,aarch64,domain ]]; then
  echo "FAIL: the table of the parts cannot be read: $every_part"
  exit 1
fi
old=0123456789abcdef0123456789abcdef01234567
# needs <filter> [<run> <reason> [<range result>]]: the needs context of a pull request run of everything, changed by a jq
# filter. The filter can call pick(<parts>), which gives the outputs of a plan of these parts with the right lists.
needs() {
  jq -nc --arg run "${2-yes}" --arg reason "${3-heavy}" --arg r "${4-success}" --arg table "$range_parts" --arg tree "$old" \
    --arg rows "$range_legs" --arg divided "$divided" --arg undivided "$undivided" '
    ($table | split("\n") | map(split(" ") | {part: .[0], cases: .[1:]})) as $all
    | ($rows | split("\n") | map(split(" ") | {key: .[0], value: .[2:]}) | from_entries) as $row
    # The entries of the matrix, with those of the cases that the leg has, or with all that it has.
    | def legs($names; $cases): $names | split(",") | map(. as $leg | split("-") as [$pair, $name]
        | ($row[$name // ""] // [] | map(select($cases == "" or (. as $c | $cases | split(",") | any(. == $c))))) as $mine
        | (if $mine == ["build"] then "runner,host,machines" elif $name == "gateway" then "runner,host"
            elif $mine | any(. == "setup" or . == "feed-service") then "runner,machines" else "runner" end) as $sets
        | {leg: $leg, cases: ($mine | join(","))} + (if $name then {programs: $sets} else {} end) + (if IN("aarch64", "domain")
            then {part: $leg, distributions: "", suffix: "-\($leg)", minutes: 64}
          else {part: "machines", distributions: (if $pair == "newest" then "debian-13,ubuntu-24.04" else "debian-12,ubuntu-22.04" end),
            minutes: (if $name then 64 else 94 end),
            suffix: (if $name and ($mine | any(. == "verify-chain") | not) then "-\($leg)"
              elif $pair == "older" then "-older" else "" end)} end))
        | tojson;
      def pick($some; $legs; $cases): .plan.outputs += {
        parts: ($some | join(",")), cases: ([$all[] | select(.part | IN($some[])) | .cases[]] | join(",")),
        left: ([$all[] | select(.part | IN($some[]) | not) | . + {reason: "not read"}] | tojson),
        domain: (if $some | any(. == "domain") then "yes" else "no" end), whole: "no", legs: legs($legs; $cases)}
        | [.plan.outputs.legs | fromjson | .[].programs // empty | split(",")[]] as $used
        | (["runner", "host", "machines"] | map(select(IN($used[])))) as $sets
        | (if $run == "yes" and $sets != [] then "yes" else "no" end) as $builds
        | .plan.outputs.builds = $builds | .programs.result = (if $builds == "yes" then "success" else "skipped" end)
        | .plan.outputs.programs = ((if $sets == [] then ["runner", "host", "machines"] else $sets end) | tojson);
      # The legs of an event whose legs build their programs themselves.
      def undivided_run: .plan.outputs.legs = legs($undivided; "") | .plan.outputs.builds = "no" | .programs.result = "skipped";
      def left(f): .plan.outputs.left |= (fromjson | f | tojson);
    {plan: {result: "success", outputs: {run: $run, reason: $reason, tree: $tree}}, range: {result: $r, outputs: {}},
      passed: {result: "success", outputs: {}}}
    | pick($all | map(.part); $divided + ",domain"; "") | .plan.outputs.parts = "every"
    | .plan.outputs.whole = (if $run == "yes" then "yes" else "no" end)
    | '"$1"
}
# result <pass|fail> <name> <needs> [<event>]
result() {
  local want=$1 name=$2 out rc=0 last
  out="$(cd "$work" && EVENT_NAME="${4-pull_request}" NEEDS="$3" bash scripts/check-integration.sh --result 2>&1)" || rc=$?
  last="check-integration.sh: PASS result"
  [ "$want" = pass ] || last="check-integration.sh: FAIL result"
  if [ -n "$3" ] && [ "$([ "$rc" = 0 ] && echo pass || echo fail)" = "$want" ] && [ "$(tail -n 1 <<<"$out")" = "$last" ]; then
    echo "ok: the result of $name is $want"
  else
    echo "FAIL: the result of $name: exit $rc, want $want: $out"
    failures=$((failures + 1))
  fi
}
# A plan of three parts, and the one of a change of range/up.sh, which the leg domain cannot read.
some='pick(["build", "setup", "aarch64"]; "newest-services,older-services,aarch64"; "build,setup")'
no_domain='pick($all | map(.part) - ["domain"]; $divided; "")'
nothing='pick([]; $divided + ",domain"; "")'
result pass "legs that passed" "$(needs .)"
result pass "every leg in the merge queue" "$(needs .)" merge_group
result pass "the undivided legs of a schedule" "$(needs undivided_run yes "every leg")" schedule
result pass "a selected run" "$(needs "$some")"
result pass "every part but the domain range" "$(needs "$no_domain")"
result fail "a selected run in the merge queue" "$(needs "$some")" merge_group
result fail "a list without one leg" "$(needs '.plan.outputs.legs = legs($divided | sub("older-restarts,"; "") + ",domain"; "")')"
result fail "a selected run without a leg that it planned" "$(needs "$some | .plan.outputs.legs = legs(\"newest-services,aarch64\"; \"build,setup\")")"
result fail "a leg that has fewer cases than the plan" "$(needs "$some | .plan.outputs.legs = legs(\"newest-services,older-services,aarch64\"; \"build\")")"
# The job programs. Faults: the legs pass with the programs of an earlier attempt, although their build failed or did not
# run in this one, or a leg builds its programs itself, or a set is not built.
for end in failure cancelled skipped abandoned; do
  result fail "a job programs that ended with $end" "$(needs ".programs.result = \"$end\"")"
done
result fail "no job programs" "$(needs 'del(.programs)')"
result fail "a plan that builds no programs" "$(needs '.plan.outputs.builds = "no" | .programs.result = "skipped"')"
result fail "a plan that does not say whether it builds programs" "$(needs 'del(.plan.outputs.builds)')"
result fail "a set of programs that is not built" "$(needs '.plan.outputs.programs = "[\"runner\",\"host\"]"')"
result fail "a leg without its sets of programs" "$(needs '.plan.outputs.legs |= (fromjson | del(.[0].programs) | tojson)')"
result fail "a leg with fewer sets of programs than its cases use" "$(needs '.plan.outputs.legs |= (fromjson | .[0].programs = "runner" | tojson)')"
result fail "programs that were built for a schedule" "$(needs 'undivided_run | .plan.outputs.builds = "yes" | .programs.result = "success"' yes "every leg")" schedule
result fail "programs that were built without a leg" "$(needs '.programs.result = "success"' no light skipped)"
result pass "a run of the leg aarch64 only, which needs no programs" "$(needs 'pick(["aarch64"]; "aarch64"; "")')"
result fail "a case in two legs" "$(needs '.plan.outputs.legs |= (fromjson | map(if .leg == "newest-reload" then .cases += ",by-hand" else . end) | tojson)')"
result fail "both pairs of legs on the same distributions" \
  "$(needs '.plan.outputs.legs |= (fromjson | map(if .part == "machines" then .distributions = "debian-13,ubuntu-24.04" else . end) | tojson)')"
result fail "an empty list of legs" "$(needs '.plan.outputs.legs = "[]"')"
result fail "a list of legs that is not JSON" "$(needs '.plan.outputs.legs = "newest"')"
result fail "a list without the domain leg that the plan needs" "$(needs '.plan.outputs.legs = legs($divided; "")')"
result fail "the divided legs for a schedule" "$(needs . yes "every leg")" schedule
result fail "a missing event" "$(needs .)" ""
result fail "a plan that does not say whether the domain leg runs" "$(needs '.plan.outputs.domain = ""')"
# The two lists of the plan. The script compares them with its own table, so a case that the plan forgets fails.
result fail "a case in neither list" "$(needs "$some | left(map(if .part == \"helper\" then .cases -= [\"way-in\"] else . end))")"
result fail "a case that ran and that the plan does not name" "$(needs "$some | .plan.outputs.cases = \"build\"")"
result fail "a part in neither list" "$(needs "$some | left(map(select(.part != \"helper\")))")"
# The braces are in single quotes, because bash 3.2 splits braces with a comma here into words.
result fail "a part in both lists" "$(needs "$some"' | left(. + [{part: "setup", cases: ["setup"], reason: "x"}])')"
result fail "a part without a reason" "$(needs "$some | left(map(if .part == \"helper\" then .reason = \"\" else . end))")"
result fail "a selected run that calls itself whole" "$(needs "$some | .plan.outputs.whole = \"yes\"")"
result pass "a light change" "$(needs . no light skipped)"
result fail "a light change in the merge queue" "$(needs . no light skipped)" merge_group
result pass "a carried head" "$(needs "$some" no "carried $old" skipped)"
result pass "a change that no part reads" "$(needs "$nothing" no nothing skipped)"
result fail "no legs, although the plan picked a part" "$(needs "$some" no nothing skipped)"
result pass "a whole run of the pull request in the merge queue" "$(needs . no "whole run 7 on $old" skipped)" merge_group
result fail "a whole run on another tree" "$(needs . no "whole run 7 on ${old/0/1}" skipped)" merge_group
result fail "a whole run as the reason on a pull request" "$(needs . no "whole run 7 on $old" skipped)"
result fail "a failed leg" "$(needs . yes heavy failure)"
result fail "a cancelled leg" "$(needs . yes heavy cancelled)"
result fail "legs that were skipped without a reason" "$(needs . yes heavy skipped)"
result fail "a plan with an unknown reason to skip" "$(needs . no "carried main" skipped)"
result fail "a failed plan" "$(needs '.plan = {result: "failure", outputs: {}} | .passed.result = "skipped"' "" "" skipped)"
result fail "a cancelled plan" "$(needs '.plan.result = "cancelled"' no light skipped)"
result fail "an abandoned leg" "$(needs . yes heavy abandoned)"
result fail "a job passed that did not run" "$(needs '.passed.result = "skipped"')"
result fail "no plan output" "$(needs '.plan.outputs = {}')"
result fail "NEEDS that is not JSON" "not json"

# ---------------------------------------------------------------------------------------
# --plan: the job plan, in a repository of its own with an origin. The stand-in gh gives one run on the old
# head, with the jobs of JOBS.
seed="$tmp/seed"
git init -q -b main "$seed" || exit 1
mkdir -p "$seed/scripts/lib" "$seed/.github/workflows" "$seed/src"
cp "$root/scripts/check-integration.sh" "$seed/scripts/check-integration.sh"
cp "$root/scripts/lib/git-env.sh" "$root/scripts/lib/crates.sh" "$seed/scripts/lib/"
echo "name: integration" >"$seed/.github/workflows/integration.yml"
seq 1 9 >"$seed/src/a.rs"
git -C "$seed" add -A && git -C "$seed" commit -qm base || exit 1
main_1="$(git -C "$seed" rev-parse HEAD)"
echo more >"$seed/src/main-only.rs"
git -C "$seed" add -A && git -C "$seed" commit -qm "main moved" || exit 1
main_2="$(git -C "$seed" rev-parse HEAD)"
git clone -q --bare "$seed" "$tmp/plan-origin.git" || exit 1
git -C "$tmp/plan-origin.git" config uploadpack.allowAnySHA1InWant true
planned="$tmp/planned"
git clone -q "$tmp/plan-origin.git" "$planned" || exit 1

mkdir -p "$tmp/plan-bin"
# RUN is "<status> <conclusion>" of the run on the old head, none, or error. JOBS is error or a list of
# "<leg>:<conclusion>". PASSED is the name of the job passed of that run. QUEUE is yes, no, error or text: the rules of
# main.
cat >"$tmp/plan-bin/gh" <<'STAND_IN'
#!/usr/bin/env bash
echo "$*" >>"$GH_LOG"
case "$2" in
  "repos/o/real/actions/workflows/integration.yml/runs?head_sha=$BEFORE_SHA&event=pull_request&per_page=100")
    [ "$RUN" != error ] || { echo "HTTP 500" >&2; exit 1; }
    jq -n --arg run "$RUN" --arg sha "$BEFORE_SHA" '($run | split(" ")) as $r
      | {id: 7, path: ".github/workflows/integration.yml", head_sha: $sha, event: "pull_request"} as $row
      | [$row + {id: 6, status: "completed", conclusion: "success", run_started_at: "2026-12-01T09:00:00Z"},
         $row + {status: $r[0], conclusion: ($r[1] // null), run_started_at: "2026-12-01T10:00:00Z"}]
      | if $run == "none" then [] else . end | {total_count: length, workflow_runs: .}'
    ;;
  "repos/o/real/actions/runs/7/jobs?filter=latest&per_page=100")
    [ "$JOBS" != error ] || { echo "HTTP 500" >&2; exit 1; }
    jq -n --arg jobs "$JOBS" --arg passed "$PASSED" '[$jobs | split(" ")[] | split(":")
      | {name: "range (\(.[0]))", status: "completed", conclusion: .[1]}] + [{name: "integration", conclusion: "success"},
        {name: $passed, conclusion: "success"}]
      | {total_count: length, jobs: .}'
    ;;
  "repos/o/real/rules/branches/main?per_page=100")
    case "$QUEUE" in
      yes) echo '[{"type":"required_status_checks"},{"type":"merge_queue"}]' ;;
      no) echo '[{"type":"required_status_checks"}]' ;;
      text) echo '{"message":"merge_queue"}' ;;
      *) echo "HTTP 500" >&2; exit 1 ;;
    esac
    ;;
  *) echo "stand-in gh: unexpected call: $*" >&2; exit 1 ;;
esac
STAND_IN
# The stand-in xtask. PICKED is the list of the parts that it picks, every, or a word for a broken program: fails, cut
# (no last line), short (a part is missing) or unknown (a part that the script does not know). TOKEN_SEEN is made when
# the program could read the token.
cat >"$tmp/plan-bin/cargo" <<'STAND_IN'
#!/usr/bin/env bash
[ -z "${GH_TOKEN:-}" ] || : >"$TOKEN_SEEN"
if [ "$1" = metadata ]; then
  echo '{"workspace_root":"/r","packages":[]}'
  exit 0
fi
[[ "$*" == "run --locked -q -p xtask -- range-plan "* ]] || { echo "stand-in cargo: unexpected call: $*" >&2; exit 1; }
echo asked >>"$GH_LOG"
[ "$PICKED" != fails ] || exit 1
if [ "$PICKED" = every ]; then
  echo "everything: x changed"
else
  for part in build gateway setup feed-service helper restarts aarch64; do
    [ "$PICKED:$part" != short:helper ] || continue
    if [[ ",$PICKED," == *",$part,"* ]]; then echo "run $part: x changed"; else echo "leave $part: not read"; fi
  done
  [ "$PICKED" != unknown ] || echo "leave new-part: not read"
fi
[ "$PICKED" = cut ] || echo "range plan complete"
STAND_IN
chmod +x "$tmp/plan-bin/gh" "$tmp/plan-bin/cargo"

# commit_on <start> <file>...: a commit that adds a line to each file, and its sha.
commit_on() {
  local start=$1 f
  shift
  git -C "$planned" checkout -q --detach "$start" || exit 1
  for f in "$@"; do
    mkdir -p "$planned/$(dirname "$f")"
    echo "changed" >>"$planned/$f"
  done
  git -C "$planned" add -A && git -C "$planned" commit -qm change || exit 1
  git -C "$planned" rev-parse HEAD
}
# plan <name> <want run> <want reason> <want legs> <head> [<env assignment> ...]: the event is a push to a pull
# request on main_2 unless an assignment says otherwise. The checkout is the head. The parts that must be picked are
# in $want_parts, which is every part of the wanted legs unless a row sets it.
all_passed="$(tr , '\n' <<<"$divided,domain" | sed 's/$/:success/' | paste -sd ' ' -)"
want_parts=""
plan() {
  local name=$1 want head=$5 out rc=0 parts=$want_parts whole=no text
  if [ -z "$parts" ]; then
    parts=every
    [[ ,$4, == *,domain,* ]] || parts=${every_part%,domain}
  fi
  [ "$2 $parts" != "yes every" ] || whole=yes
  want="$(printf 'run=%s\nreason=%s\ndomain=%s\nparts=%s\ntree=%s\nwhole=%s\nlegs=%s' "$2" "$3" \
    "$([[ ,$parts, == *,domain,* || $parts == every ]] && echo yes || echo no)" "${parts#none}" \
    "$(git -C "$planned" rev-parse "$head^{tree}")" "$whole" "$4")"
  want_parts=""
  shift 5
  : >"$tmp/gh.log"
  git -C "$planned" checkout -q --detach "$head" || exit 1
  out="$(cd "$planned" && env PATH="$tmp/plan-bin:$PATH" GH_LOG="$tmp/gh.log" GH_REPO=o/real GH_TOKEN=x TOKEN_SEEN="$tmp/token" \
    EVENT_NAME=pull_request BASE_REF=main BASE_SHA="$main_2" HEAD_SHA="$head" BEFORE_SHA="$before" \
    RUN="completed success" JOBS="$all_passed" PASSED="every case passed on $old" QUEUE=yes PICKED=every "$@" \
    bash scripts/check-integration.sh --plan 2>"$tmp/plan.err")" || rc=$?
  sed -n 's/^legs=//p' <<<"$out" >"$tmp/legs"
  text=$out
  # The legs by name. whole_range reads the rest of each entry. --result judges the lists.
  out="$(grep -vE '^(cases|left|legs|builds|programs)=' <<<"$text"
    printf 'legs=%s' "$(jq -r 'map(.leg) | join(",")' "$tmp/legs" 2>/dev/null)")"
  # Faults: a set of programs that a leg names is not built, or the matrix of the job programs is empty, which GitHub
  # refuses also for a job that is skipped.
  if ! jq -e --slurpfile legs "$tmp/legs" '[$legs[0][].programs // empty | split(",")[]] as $used | length > 0
      and (if $used == [] then . == ["runner", "host", "machines"] else sort == ($used | unique) end)' \
    <<<"$(sed -n 's/^programs=//p' <<<"$text")" >/dev/null; then
    echo "FAIL: the plan of $name: the programs are not those of the legs: $text"
    failures=$((failures + 1))
  fi
  if [ "$rc" = 0 ] && [ "$out" = "$want" ]; then
    echo "ok: the plan of $name"
  else
    echo "FAIL: the plan of $name: exit $rc, got:"
    printf '%s\nwant:\n%s\n' "$out" "$want" | sed 's/^/  /'
    sed 's/^/  | /' "$tmp/plan.err"
    failures=$((failures + 1))
  fi
  # What --plan prints, --result takes, with the same event.
  result pass "the plan of $name" "$(jq -nR --arg text "$text" '($text | split("\n")
      | map(capture("^(?<key>[a-z]+)=(?<value>.*)$")) | from_entries) as $out
    | {plan: {result: "success", outputs: $out}, range: {result: (if $out.run == "yes" then "success" else "skipped" end)},
       programs: {result: (if $out.builds == "yes" then "success" else "skipped" end)}, passed: {result: "success"}}')" "$(printf '%s\n' "$@" | sed -n 's/^EVENT_NAME=//p' | grep . || echo pull_request)" >"$tmp/result"
  grep -v '^ok: ' "$tmp/result"
}
every=$divided,domain
before="$(commit_on "$main_1" src/new.rs)"
head="$(commit_on "$main_2" src/new.rs)"
plan "a clean rebase of a head that passed" no "carried $before" "$every" "$head"
plan "a rebase after a failed run" yes heavy "$every" "$head" RUN="completed failure"
plan "a rebase during a run" yes heavy "$every" "$head" RUN="in_progress"
plan "a rebase of a head with no run" yes heavy "$every" "$head" RUN=none
plan "a gh error on the run" yes heavy "$every" "$head" RUN=error
plan "a gh error on the jobs" yes heavy "$every" "$head" JOBS=error
plan "an old run without a leg that the new head needs" yes heavy "$every" "$head" JOBS="${all_passed/ domain:success/}"
plan "an old run in which one leg of one pair did not pass" yes heavy "$every" "$head" \
  JOBS="${all_passed/older-restarts:success/older-restarts:failure}"
plan "an old run that was light" yes heavy "$every" "$head" JOBS="${all_passed//success/skipped}" PASSED="no range: light"
# The parts of the old run. A run of fewer parts can have the same legs.
services_and_domain=newest-services,older-services,domain
want_parts=build,setup,domain
plan "an old run with more parts" no "carried $before" "$services_and_domain" "$head" PICKED=build,setup \
  PASSED="parts build,setup,aarch64,domain passed on $old"
want_parts=build,setup,domain
plan "an old run with fewer parts" yes heavy "$services_and_domain" "$head" PICKED=build,setup \
  PASSED="parts build,feed-service,domain passed on $old"
plan "a pull request on another base than main" yes heavy "$every" "$head" BASE_REF=other
plan "the merge queue" yes heavy "$every" "$head" EVENT_NAME=merge_group
plan "an old head that cannot be fetched" yes heavy "$every" "$head" BEFORE_SHA=1234567890abcdef1234567890abcdef12345678
plan "an empty old head" yes heavy "$every" "$head" BEFORE_SHA=
plan "an all-zero old head" yes heavy "$every" "$head" BEFORE_SHA=0000000000000000000000000000000000000000
plan "a changed line" yes heavy "$every" "$(commit_on "$main_2" src/new.rs src/other.rs)"

# The old head is only on GitHub, as after a force-push.
git -C "$planned" push -q origin "$before:refs/heads/old" && rm -rf "$tmp/kept" && mv "$planned" "$tmp/kept" &&
  git clone -q --no-local --single-branch "$tmp/plan-origin.git" "$planned" && git -C "$planned" fetch -q "$tmp/kept" "$head" || exit 1
git -C "$tmp/plan-origin.git" update-ref -d refs/heads/old
plan "an old head that is only on GitHub" no "carried $before" "$every" "$head"

# A gate file that differs between the two heads although the commits of the task are the same.
git -C "$planned" checkout -q --detach "$main_2" && echo "# new" >>"$planned/.github/workflows/integration.yml" &&
  git -C "$planned" commit -qam "a gate change on main" || exit 1
gate_main="$(git -C "$planned" rev-parse HEAD)"
git -C "$planned" update-ref refs/remotes/origin/main "$gate_main"
plan "a changed gate file" yes heavy "$every" "$(commit_on "$gate_main" src/new.rs)" BASE_SHA="$gate_main"
git -C "$planned" update-ref refs/remotes/origin/main "$main_2"

# with_merge <file>: the change on main_2 with a merge commit on top that adds the file, which a range-diff
# does not show.
with_merge() {
  local first side
  first="$(commit_on "$main_2" src/new.rs)"
  side="$(commit_on "$first" src/side.rs)"
  git -C "$planned" checkout -q --detach "$first" && git -C "$planned" merge -q --no-ff --no-commit "$side" >/dev/null || exit 1
  [ -z "$1" ] || echo x >"$planned/$1"
  git -C "$planned" add -A && git -C "$planned" commit -qm merge || exit 1
  git -C "$planned" rev-parse HEAD
}
before="$(with_merge "")"
plan "a change that only a merge commit has" yes heavy "$every" "$(with_merge hidden.rs)"

# whole_range <event> <cases> <minutes>: the legs with machines of the last plan have each case once on each distribution
# of range/machines.toml, and the minutes. build can be in several legs. The word every stands for a leg without a list.
# Two legs never share the names of their artifacts, and a run has at most ten legs, because the account has 20 jobs.
distributions="$(sed -n 's/^distribution = "\(.*\) \(.*\)"$/\1-\2/p' "$root/range/machines.toml" | sort -u)"
whole_range() {
  local want got one distribution
  want="$(for one in $2; do
    for distribution in $distributions; do echo "$distribution $one $3"; done
  done | sort)"
  got="$(jq -r '.[] | select(.part == "machines") | . as $leg | .distributions | split(",")[] as $on
    | $leg.cases | if . == "" then "every" else split(",")[] end | "\($on) \(.) \($leg.minutes)"' "$tmp/legs" |
    sort | awk '$2 != "build" || !seen[$0]++')"
  if [ -z "$distributions" ] || [ "$got" != "$want" ]; then
    echo "FAIL: the machine range of the event $1 is not whole:"
    printf '%s\nwant:\n%s\n' "$got" "$want" | sed 's/^/  /'
    failures=$((failures + 1))
  fi
  if ! jq -e '(map(.suffix) | unique | length) == length and length <= 10' "$tmp/legs" >/dev/null; then
    echo "FAIL: two legs of the event $1 have the same suffix, or it has more than ten legs"
    failures=$((failures + 1))
  fi
}
# With a list, the range test runs setup and feed-service at the same time. So each leg with machines of these two events
# has one, and no leg of another event has. whole_range fails for a leg without a list here, and for one with a list there.
every_case="$(cut -s -d ' ' -f 2- <<<"$range_parts")"
plan "the legs of the merge queue" yes heavy "$every" "$head" EVENT_NAME=merge_group
whole_range merge_group "$every_case" 64
plan "the legs of a pull request" yes heavy "$every" "$head"
whole_range pull_request "$every_case" 64
want_parts=build
plan "a change of the case build only" yes heavy newest-gateway,older-gateway "$(commit_on "$main_2" scripts/x.sh)" \
  BEFORE_SHA= PICKED=build
if ! jq -e 'all(.[]; .cases == "build")' "$tmp/legs" >/dev/null; then
  echo "FAIL: the legs of the case build have other cases"
  failures=$((failures + 1))
fi
# A table of the script that has a case in no leg, or in two. The plan fails, and so does the result, although the legs
# are those of the table.
for wrong in 's/ by-hand / /' 's/^reload planted /&by-hand /' 's/ firewall-reads / /' \
  's/^restarts planted /&firewall-reads /' 's/ firewall-load-tables//' 's/^restarts planted /&firewall-load-tables /'; do
  git -C "$planned" checkout -q --detach "$head" || exit 1
  sed "/^range_legs='/,/'\$/$wrong" "$root/scripts/check-integration.sh" >"$planned/scripts/check-integration.sh"
  if git -C "$planned" diff --quiet; then
    echo "FAIL: the row $wrong changes nothing"
    failures=$((failures + 1))
  fi
  if (cd "$planned" && env PATH="$tmp/plan-bin:$PATH" GH_LOG="$tmp/gh.log" GH_REPO=o/real GH_TOKEN=x EVENT_NAME=merge_group \
    BASE_SHA="$main_2" HEAD_SHA="" BEFORE_SHA="" bash scripts/check-integration.sh --plan) >"$tmp/wrong" 2>&1; then
    echo "FAIL: a table of the legs changed with $wrong gives a plan"
    failures=$((failures + 1))
  fi
  wrong_legs="$(sed -n "/^range_legs='/,/'\$/p" "$planned/scripts/check-integration.sh" | sed "s/^range_legs='//; s/'\$//")"
  wrong_needs="$(range_legs=$wrong_legs && needs .)"
  if (cd "$planned" && EVENT_NAME=pull_request NEEDS="$wrong_needs" bash scripts/check-integration.sh --result) >"$tmp/wrong"; then
    echo "FAIL: the result takes legs of a table changed with $wrong"
    failures=$((failures + 1))
  fi
  git -C "$planned" checkout -q -- scripts/check-integration.sh || exit 1
done
# The daily run, a run by hand and the run of a release, whose event is the push of the tag.
for event in schedule workflow_dispatch push; do
  plan "the event $event" yes "every leg, for the event $event" "$undivided" "$main_2" EVENT_NAME=$event BASE_SHA= HEAD_SHA= BEFORE_SHA=
  whole_range $event every 94
done
plan "a light change" no light "$every" "$(commit_on "$main_2" docs/a.txt README.md)" BEFORE_SHA=
plan "a light change in the merge queue" yes heavy "$every" "$(commit_on "$main_2" README.md)" EVENT_NAME=merge_group
want_parts=build,feed-service
plan "docs/install.md, which a case reads" yes heavy newest-services,older-services "$(commit_on "$main_2" docs/install.md)" \
  BEFORE_SHA= PICKED=build,feed-service
want_parts=none
plan "a change that no part reads" no nothing "$every" "$(commit_on "$main_2" scripts/x.sh)" BEFORE_SHA= PICKED=none
if [ -e "$tmp/token" ]; then
  echo "FAIL: the program that picks the parts got the token"
  failures=$((failures + 1))
fi
for broken in fails cut short unknown; do
  plan "a program that picks the parts and is broken: $broken" yes heavy "$divided" \
    "$(commit_on "$main_2" scripts/x.sh)" BEFORE_SHA= PICKED="$broken"
done
# Without the merge queue, nothing runs what a pull request leaves out.
for queue in no error text; do
  plan "a rebase when the answer about the merge queue is $queue" yes heavy "$every" "$(commit_on "$main_2" scripts/x.sh)" \
    QUEUE="$queue" PICKED=build
done
# The program is built from the change, so it does not judge a change of its own rules.
for file in crates/xtask/src/a.rs Cargo.toml rust-toolchain.toml .cargo/config.toml; do
  plan "a change of $file" yes heavy "$every" "$(commit_on "$main_2" "$file")" BEFORE_SHA= PICKED=build
  if grep -qx asked "$tmp/gh.log"; then
    echo "FAIL: a change of $file asked the program that it changes"
    failures=$((failures + 1))
  fi
done
plan "a base that is missing" yes heavy "$every" "$(commit_on "$main_2" scripts/x.sh)" BASE_SHA= BEFORE_SHA=
# The files of the repository that the domain suite opens when it runs: its scripts and the verifier of the record.
suite_files="$(sed -n 's/.*repo\.join("\([^"]*\)").*/\1/p' "$root/crates/range-test/src/domain/mod.rs")"
if ! grep -qx "range/domain/up.sh" <<<"$suite_files"; then
  echo "FAIL: no files of the domain suite found in crates/range-test/src/domain/mod.rs"
  failures=$((failures + 1))
fi
for file in $suite_files scripts/check-integration.sh scripts/lib/x.sh crates/lookup/src/a.rs crates/helper/tests/a.rs; do
  plan "a change of $file" yes heavy "$every" "$(commit_on "$main_2" "$file")" BEFORE_SHA=
done
for file in scripts/check.sh range/up.sh specs/a.tla crates/executor/src/a.rs; do
  plan "a change of $file, which the domain range cannot read" yes heavy "$divided" "$(commit_on "$main_2" "$file")" BEFORE_SHA=
done

# ---------------------------------------------------------------------------------------
# The step "Choose the size of the check" of ci.yml, taken out of the workflow and run as GitHub runs it.
awk '
  /^      - / { step = ($0 == "      - name: Choose the size of the check"); run = 0; next }
  step && run && /^          / { print substr($0, 11) }
  step && $0 == "        run: |" { run = 1 }' "$root/.github/workflows/ci.yml" >"$tmp/size.sh"
if [ ! -s "$tmp/size.sh" ]; then
  echo "FAIL: ci.yml has no step Choose the size of the check"
  failures=$((failures + 1))
fi
# size <name> <want: selected or everything> <head> [<env assignment> ...]: the event is that of plan, without an old
# head. ANSWER replaces the script by a stand-in that prints this text and exits with ANSWER_EXIT.
size() {
  local name=$1 want=$2 head=$3 got=everything setting
  shift 3
  git -C "$planned" checkout -q --detach "$head" || exit 1
  for setting in "$@"; do
    [[ $setting != ANSWER=* ]] ||
      printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$ANSWER"\nexit "${ANSWER_EXIT:-0}"\n' >"$planned/scripts/check-integration.sh"
  done
  : >"$tmp/size.out"
  (cd "$planned" && env PATH="$tmp/plan-bin:$PATH" GH_LOG="$tmp/gh.log" GH_REPO=o/real GH_TOKEN=x TOKEN_SEEN="$tmp/token" \
    EVENT_NAME=pull_request BASE_REF=main BASE_SHA="$main_2" HEAD_SHA="$head" BEFORE_SHA= QUEUE=yes PICKED=every \
    GITHUB_OUTPUT="$tmp/size.out" "$@" bash --noprofile --norc -eo pipefail "$tmp/size.sh") >"$tmp/size.log" 2>&1
  git -C "$planned" checkout -q -- scripts/check-integration.sh || exit 1
  [ "$(cat "$tmp/size.out")" != "select=true" ] || got=selected
  if [ "$got" = "$want" ] && { [ "$got" = selected ] || [ ! -s "$tmp/size.out" ]; }; then
    echo "ok: the size of the check for $name is $want"
  else
    echo "FAIL: the size of the check for $name is not $want, the output is '$(cat "$tmp/size.out")'"
    sed 's/^/  | /' "$tmp/size.log"
    failures=$((failures + 1))
  fi
}
heavy="$(commit_on "$main_2" src/new.rs)"
size "a change that needs every part" everything "$heavy"
size "a change that needs some parts" selected "$heavy" PICKED=build
size "a light change" selected "$(commit_on "$main_2" README.md)"
size "a script that fails after its answer" everything "$heavy" ANSWER=whole=no ANSWER_EXIT=1
size "a script that does not say" everything "$heavy" ANSWER=run=yes

# ---------------------------------------------------------------------------------------
# The step "Run scripts/check-integration.sh" of integration.yml, which hands the entry of the matrix to the script. Its
# variables are read from the workflow, and the script is a stand-in that prints what it got.
awk '
  /^      - / { step = ($0 == "      - name: Run scripts/check-integration.sh"); part = ""; next }
  step && $0 == "        env:" { part = "env"; next }
  step && $0 == "        run: |" { part = "run"; next }
  step && part != "" && /^          / { print substr($0, 11) >(out "." part) }
' out="$tmp/leg" "$root/.github/workflows/integration.yml"
mkdir -p "$tmp/leg/scripts"
cat >"$tmp/leg/scripts/check-integration.sh" <<'EOF'
#!/usr/bin/env bash
echo "part=${SEAWALL_INTEGRATION_PART-unset} distributions=${SEAWALL_INTEGRATION_DISTRIBUTIONS-unset} cases=${SEAWALL_INTEGRATION_CASES-unset} programs=${SEAWALL_INTEGRATION_PROGRAMS-unset} in ${SEAWALL_INTEGRATION_PROGRAMS_DIR-unset}" >"$GOT"
echo "check-integration.sh: PASS range"
EOF
chmod +x "$tmp/leg/scripts/check-integration.sh"
# leg <part> <distributions> <cases> <programs> <want>: the step for this entry of the matrix.
leg() {
  local line name value got
  local -a settings=()
  while IFS= read -r line; do
    name=${line%%: *}
    value=${line#*: }
    case "$value" in
      '${{ matrix.part }}') settings+=("$name=$1") ;;
      '${{ matrix.distributions }}') settings+=("$name=$2") ;;
      '${{ matrix.cases }}') settings+=("$name=$3") ;;
      '${{ matrix.programs }}') settings+=("$name=$4") ;;
      '${{ runner.temp }}/range-programs') settings+=("$name=$tmp/leg/programs") ;;
    esac
  done <"$tmp/leg.env"
  rm -rf "$tmp/leg.got" "$tmp/leg/programs"
  (cd "$tmp/leg" && env DISTRIBUTIONS= CASES= RUNNER_TEMP="$tmp/leg" GOT="$tmp/leg.got" ${settings[@]+"${settings[@]}"} \
    bash --noprofile --norc -eo pipefail "$tmp/leg.run") >"$tmp/leg.log" 2>&1 || cat "$tmp/leg.log"
  got="$(cat "$tmp/leg.got" 2>/dev/null)"
  # The file stop ends the downloads of a leg that failed early.
  if [ "$got" = "$5 in $tmp/leg/programs" ] && [ -e "$tmp/leg/programs/stop" ]; then
    echo "ok: the workflow gives the script $5"
  else
    echo "FAIL: the workflow gives the script '$got', not '$5'"
    failures=$((failures + 1))
  fi
}
leg machines debian-12,debian-13 build,setup runner,machines "part=machines distributions=debian-12,debian-13 cases=build,setup programs=runner,machines"
leg machines debian-12,debian-13 "" "" "part=machines distributions=debian-12,debian-13 cases=unset programs="
leg domain "" "" "" "part=domain distributions=unset cases=unset programs="

# The names of the jobs that --whole-pass, the carry and scripts/merge.sh read, each once in its workflow. A job without
# the key name has the name of its key.
while IFS='|' read -r file line; do
  if [ "$(grep -cxF -- "$line" "$root/.github/workflows/$file")" != 1 ]; then
    echo "FAIL: $file has the line '$line' not exactly once"
    failures=$((failures + 1))
  fi
done <<'EOF'
ci.yml|  check:
ci.yml|    name: every step passed on ${{ needs.check.outputs.tree }}
integration.yml|  plan:
integration.yml|    name: programs (${{ matrix.set }})
integration.yml|    name: range (${{ matrix.leg }})
integration.yml|  integration:
integration.yml|      ${{ needs.plan.outputs.run == 'no' && format('no range: {0}', needs.plan.outputs.reason)
integration.yml|      || needs.plan.outputs.whole == 'yes' && format('every case passed on {0}', needs.plan.outputs.tree)
integration.yml|      || format('parts {0} passed on {1}', needs.plan.outputs.parts, needs.plan.outputs.tree) }}
EOF
if grep -A1 -E '^  (check|plan|integration):$' "$root/.github/workflows/ci.yml" "$root/.github/workflows/integration.yml" | grep -E '^[^ ]*-    name: '; then
  echo "FAIL: a job that is read by its key has another name"
  failures=$((failures + 1))
fi

# ---------------------------------------------------------------------------------------
# --whole-pass: the pass of the pull request for the merge queue. The stand-in gh gives the files of $tmp/pass.
mkdir -p "$tmp/pass" "$tmp/pass-bin"
cat >"$tmp/pass-bin/gh" <<'STAND_IN'
#!/usr/bin/env bash
case "$2" in
  repos/o/real/git/ref/pull/12/head) file=head ;;
  "repos/o/real/actions/workflows/$WORKFLOW/runs?head_sha=$old&event=pull_request&per_page=100") file=runs ;;
  "repos/o/real/actions/runs/7/jobs?filter=latest&per_page=100") file=jobs ;;
  *) echo "stand-in gh: unexpected call: $*" >&2; exit 1 ;;
esac
jq -e 'if . == "error" then error else . end' "$PASS/$file"
STAND_IN
chmod +x "$tmp/pass-bin/gh"
queue_tree="$(git -C "$planned" rev-parse 'HEAD^{tree}')"
# whole_pass <pass|none> <name> <workflow> [<filter> [<branch>]]: the filter changes {head, runs, jobs}, which else are
# those of a pass. .run and .jobs are short for the one run and the list of the jobs.
whole_pass() {
  local want=$1 name="$2, $3" out rc=0 file kind="every case passed on" expected=""
  [ "$3" != ci.yml ] || kind="every step passed on"
  jq -nc --arg old "$old" --arg tree "$queue_tree" --arg kind "$kind" --arg workflow "$3" '
    def ago($seconds): now - $seconds | floor | todate;
    def job($name; $end): {name: $name, conclusion: $end};
    {head: {object: {sha: $old}}, jobs: [job($kind + " " + $tree; "success"), job("check"; "success"), job("range (domain)"; "success")],
     run: {id: 7, path: ".github/workflows/\($workflow)", head_sha: $old, event: "pull_request", status: "completed",
       conclusion: "success", created_at: ago(86000), run_started_at: ago(4000)}, more: [], hidden: 0}
    | '"${4:-.}"' | . as $all | {head, runs: ([.run] + .more | {total_count: length, workflow_runs: .}),
      jobs: (if .jobs == "error" then "error" else {total_count: (.jobs | length + $all.hidden), jobs: .jobs} end)}' >"$tmp/pass/all" || { echo "FAIL: the row $name has a wrong filter"; failures=$((failures + 1)); return; }
  for file in head runs jobs; do jq ".$file" "$tmp/pass/all" >"$tmp/pass/$file"; done
  out="$(cd "$planned" && env PATH="$tmp/pass-bin:$PATH" PASS="$tmp/pass" WORKFLOW="$3" old="$old" GH_REPO=o/real GH_TOKEN=x \
    QUEUE_REF="${5-refs/heads/gh-readonly-queue/main/pr-12-$old}" \
    bash scripts/check-integration.sh --whole-pass "$3" 2>"$tmp/pass/err")" || rc=$?
  [ "$want" != pass ] || expected="whole run 7 on $queue_tree"
  if [ "$out" = "$expected" ] && [ "$([ "$rc" = 0 ] && echo pass || echo none)" = "$want" ] &&
    { [ "$want" = pass ] || grep -q '^check-integration.sh: no whole pass: ' "$tmp/pass/err"; }; then
    echo "ok: the whole pass of $name is $want"
  else
    echo "FAIL: the whole pass of $name: exit $rc, want $want, got '$out': $(cat "$tmp/pass/err")"
    failures=$((failures + 1))
  fi
}
for workflow in integration.yml ci.yml; do
  whole_pass pass "a whole run on the same tree" "$workflow"
  whole_pass none "a whole run on another tree" "$workflow" '.jobs[0].name |= sub("[0-9a-f]{40}$"; $old)'
  whole_pass none "a run of 24 hours ago with a new attempt" "$workflow" '.run.created_at = ago(86400)'
  whole_pass none "a newer run that has not ended" "$workflow" \
    '.more = [.run + {id: 8, status: "in_progress", conclusion: null, run_started_at: ago(10)}]'
  whole_pass none "two newest runs" "$workflow" '.more = [.run + {id: 8}]'
  whole_pass none "a list that lacks a job" "$workflow" '.hidden = 1'
  whole_pass none "a run without the named job" "$workflow" '.jobs |= .[1:]'
  whole_pass none "a named job that did not pass" "$workflow" '.jobs[0].conclusion = "failure"'
  whole_pass none "two named jobs" "$workflow" '.jobs += [job($kind + " " + $old; "success")]'
  whole_pass none "a head that cannot be read" "$workflow" '.head = "error"'
  whole_pass none "runs that cannot be read" "$workflow" '.run = "error"'
  whole_pass none "jobs that cannot be read" "$workflow" '.jobs = "error"'
  whole_pass none "a branch that is not of the queue" "$workflow" . refs/heads/main
done
whole_pass none "a failed run" integration.yml '.run.conclusion = "failure"'
for name in "parts build,gateway passed on" "no range: light" "no range: carried"; do
  whole_pass none "a run with the job '$name'" integration.yml ".jobs[0].name = \"$name \" + \$tree"
done
# No merge waits for the macOS jobs, so the end of the run does not count.
whole_pass pass "a run whose macOS job waits" ci.yml '.run += {status: "queued", conclusion: null}'
whole_pass pass "a run whose macOS job was cancelled" ci.yml '.run.conclusion = "cancelled"'
whole_pass none "a run whose job check failed" ci.yml '.jobs[1].conclusion = "failure"'
whole_pass none "a workflow without a rule" other.yml

if [ "$failures" -ne 0 ]; then
  echo "test_check_integration.sh: $failures case(s) failed"
  exit 1
fi
echo "test_check_integration.sh: all cases passed"
