#!/usr/bin/env bash
# Tests scripts/check-integration.sh in a temporary repository with stub range/up.sh and
# range/down.sh and a stub cargo first on PATH, which record their calls, so it builds nothing and
# starts no virtual machine. Step 1: a change of Markdown files, docs/ or .claude/ only is light
# and calls no stub; any other change, a rename of a heavy file to a light path, an all-zero base,
# an unknown base and a missing base are heavy. Step 2: every heavy case first calls cargo run
# --locked -p xtask -- helper-test --target aarch64-unknown-linux-musl from the repository root,
# then the domain suite of seawall-range-test on <dir>/domain, then up.sh, then the one cargo run of seawall-range-test with --export <dir>/fixes-record and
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
# A failing domain suite prints "FAIL domain <case>" and the logs of <dir>/domain/logs/, and calls no
# range stub. The parts machines and domain run their own steps only. SEAWALL_INTEGRATION_DISTRIBUTIONS goes to
# up.sh and to the range-test call as --distribution, and a bad value fails setup and calls nothing. A run folder that this run did
# not make is never touched, whenever it appears, and a signal during up.sh calls down.sh only when
# up.sh leaves <dir>/run/. A domain suite that writes no log prints none of an earlier run. An
# <dir>/fixes-record/ and an <dir>/signed-plans-record/ of an earlier run are removed before
# up.sh. The light and heavy cases run once more with GIT_DIR set to another repository, as inside
# a git hook.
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
echo "up $*" >>"$STUB_CALLS"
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
EOF
# STUB_CONSOLE=<name> makes the stub down.sh write the console log <dir>/logs/<name>, as the real
# one copies the console logs of the run, those of a variant start among them, to <dir>/logs/.
cat >"$work/range/down.sh" <<'EOF'
#!/usr/bin/env bash
echo "down $*" >>"$STUB_CALLS"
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
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "cargo $* in $PWD" >>"$STUB_CALLS"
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
  cargo:*helper-test* | range-test:*"-p range-test"*) exit 1 ;;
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
  : >"$tmp/calls"
  out="$(cd "$work" && env PATH="$tmp/bin:$PATH" STUB_CALLS="$tmp/calls" SEAWALL_RANGE_DIR="$tmp/range-dir" "$@" \
    bash scripts/check-integration.sh "$base" 2>&1)" || rc=$?
  calls="$(tr '\n' ';' <"$tmp/calls")"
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
range_test_call="cargo run --locked --release -p range-test -- --run $tmp/range-dir/run --export $tmp/range-dir/fixes-record --out $tmp/range-dir/signed-plans-record in $work_root"
domain_call="cargo run --release --locked -p range-test -- --suite domain --run $tmp/range-dir/domain in $work_root;"
domain_down="domain-down $tmp/range-dir/domain;"
before_conform="${cargo_call}${domain_call}up ;$range_test_call;"
traces="$tmp/range-dir/traces"
conform_calls="cargo run --locked --release -p record-trace -- $tmp/range-dir/fixes-record $traces in $work_root;\
everystate conform -config specs/Record.conform.cfg -hidden 3 -trace $traces/pa.record.jsonl specs/Record.tla in $work_root;\
everystate conform -config specs/FixFlow.conform.cfg -hidden 12 -trace $traces/pa.fixflow.jsonl specs/FixFlow.tla in $work_root;"
signed_convert="cargo run --locked --release -p record-trace -- --signed-plans $tmp/range-dir/signed-plans-record/signed-plans.jsonl $traces in $work_root;"
signed_conform="everystate conform -config specs/SignedPlans.conform.cfg -hidden 1 -trace $traces/signed-plans.signedplans.jsonl specs/SignedPlans.tla in $work_root;"
after_up="$range_test_call;${conform_calls}${signed_convert}${signed_conform}down ;"
range_calls="${cargo_call}${domain_call}up ;$after_up"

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
expect "a failing up.sh calls no other stub" "$base_sha" 1 "check-integration.sh: FAIL up" "${cargo_call}${domain_call}up ;" STUB_FAIL=up
expect "a failing down.sh fails the check" "$base_sha" 1 "check-integration.sh: FAIL down" "$range_calls" STUB_FAIL=down
rm -rf "$tmp/range-dir/run"
expect "a signal during up.sh that ends well calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}${domain_call}up ;down ;" STUB_TERM=0
expect "a signal during up.sh that cleans up calls no down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}${domain_call}up ;" STUB_TERM=1
expect "a signal that ends the cleanup of up.sh calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}${domain_call}up ;down ;" STUB_TERM=1 STUB_LEFT=1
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

expect "the part machines runs no domain suite" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${cargo_call}up ;$after_up" SEAWALL_INTEGRATION_PART=machines
expect "the part machines prints no domain log" "$base_sha" 1 "check-integration.sh: FAIL up" "${cargo_call}up ;" \
  SEAWALL_INTEGRATION_PART=machines STUB_FAIL=up
if grep -qxF "$domain_log" "$tmp/out"; then
  echo "FAIL: the part machines printed the log of an earlier domain range"
  failures=$((failures + 1))
fi
expect "the part domain runs the domain suite only, without everystate" "$base_sha" 0 "check-integration.sh: PASS range" \
  "$domain_call" SEAWALL_INTEGRATION_PART=domain STUB_FAIL=version
expect "the part all is the default" "$base_sha" 0 "check-integration.sh: PASS range" "$range_calls" \
  SEAWALL_INTEGRATION_PART=all
expect "an unknown part fails setup and calls nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
  SEAWALL_INTEGRATION_PART=other

pair=debian-12,ubuntu-22.04
only_calls="${cargo_call}up --distribution $pair;${range_test_call/ in / --distribution $pair in };"
only_after="${conform_calls}${signed_convert}${signed_conform}down ;"
for run in first second; do
  expect "the distributions go to up.sh and the range test, $run run" "$base_sha" 0 "check-integration.sh: PASS range" \
    "$only_calls$only_after" SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair
done
expect "a signal during up.sh with distributions calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "${cargo_call}up --distribution $pair;down ;" SEAWALL_INTEGRATION_PART=machines \
  SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair STUB_TERM=0
for bad in '' 'debian 12' 'debian-12;true' 'debian-12
ubuntu-22.04' 'Debian-12'; do
  expect "the distributions '$bad' fail setup and call nothing" "$base_sha" 1 "check-integration.sh: FAIL setup" "" \
    SEAWALL_INTEGRATION_DISTRIBUTIONS="$bad"
done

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
  "${cargo_call}${domain_call}" STUB_OTHER=domain-machines
other_stays "$tmp/range-dir" machines
expect "a machine range that appears just before up.sh is not stopped" "$base_sha" 1 "check-integration.sh: FAIL up" \
  "${cargo_call}${domain_call}up ;" STUB_OTHER=up-machines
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

if [ "$failures" -ne 0 ]; then
  echo "test_check_integration.sh: $failures case(s) failed"
  exit 1
fi
echo "test_check_integration.sh: all cases passed"
