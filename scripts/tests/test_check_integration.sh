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
# range stub. Each part runs its own steps only. SEAWALL_INTEGRATION_DISTRIBUTIONS goes to
# up.sh and to the range-test call as --distribution, and a bad value fails setup and calls nothing. A run folder that this run did
# not make is never touched, whenever it appears, and a signal during up.sh calls down.sh only when
# up.sh leaves <dir>/run/. A domain suite that writes no log prints none of an earlier run. An
# <dir>/fixes-record/ and an <dir>/signed-plans-record/ of an earlier run are removed before
# up.sh. The light and heavy cases run once more with GIT_DIR set to another repository, as inside
# a git hook.
# Then come a table for --result, one row for each way in which the legs or the plan can end, and one for --plan,
# in a repository of its own with an origin and a stand-in gh.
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

expect "the part machines runs no domain suite and no aarch64 tests" "$base_sha" 0 "check-integration.sh: PASS range" \
  "up ;$after_up" SEAWALL_INTEGRATION_PART=machines
expect "the parts aarch64 and machines run no domain suite" "$base_sha" 0 "check-integration.sh: PASS range" \
  "${cargo_call}up ;$after_up" SEAWALL_INTEGRATION_PART=aarch64,machines
expect "the part machines prints no domain log" "$base_sha" 1 "check-integration.sh: FAIL up" "up ;" \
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
only_calls="up --distribution $pair;${range_test_call/ in / --distribution $pair in };"
only_after="${conform_calls}${signed_convert}${signed_conform}down ;"
for run in first second; do
  expect "the distributions go to up.sh and the range test, $run run" "$base_sha" 0 "check-integration.sh: PASS range" \
    "$only_calls$only_after" SEAWALL_INTEGRATION_PART=machines SEAWALL_INTEGRATION_DISTRIBUTIONS=$pair
done
expect "a signal during up.sh with distributions calls down.sh" "$base_sha" 1 "check-integration.sh: FAIL interrupted" \
  "up --distribution $pair;down ;" SEAWALL_INTEGRATION_PART=machines \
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

# ---------------------------------------------------------------------------------------
# --result: the job integration, whose result is the required check. The needs context of the workflow comes
# in as JSON.

# needs <plan result> <run> <reason> <range result>
needs() {
  jq -nc --arg p "$1" --arg run "$2" --arg reason "$3" --arg r "$4" \
    '{plan: {result: $p, outputs: {run: $run, reason: $reason, legs: "[]"}}, range: {result: $r, outputs: {}}}'
}
# result <pass|fail> <name> <needs>
result() {
  local want=$1 name=$2 out rc=0 last
  out="$(cd "$work" && NEEDS="$3" bash scripts/check-integration.sh --result 2>&1)" || rc=$?
  last="check-integration.sh: PASS result"
  [ "$want" = pass ] || last="check-integration.sh: FAIL result"
  if [ "$([ "$rc" = 0 ] && echo pass || echo fail)" = "$want" ] && [ "$(tail -n 1 <<<"$out")" = "$last" ]; then
    echo "ok: the result of $name is $want"
  else
    echo "FAIL: the result of $name: exit $rc, want $want: $out"
    failures=$((failures + 1))
  fi
}
old=0123456789abcdef0123456789abcdef01234567
result pass "legs that passed" "$(needs success yes heavy success)"
result pass "a light change" "$(needs success no light skipped)"
result pass "a carried head" "$(needs success no "carried $old" skipped)"
result fail "a failed leg" "$(needs success yes heavy failure)"
result fail "a cancelled leg" "$(needs success yes heavy cancelled)"
result fail "legs that were skipped without a reason" "$(needs success yes heavy skipped)"
result fail "a plan with an unknown reason to skip" "$(needs success no "carried main" skipped)"
result fail "a failed plan" "$(needs failure "" "" skipped)"
result fail "a cancelled plan" "$(needs cancelled no light skipped)"
result fail "an abandoned leg" "$(needs success yes heavy abandoned)"
result fail "no plan output" "$(needs success "" "" success)"
result fail "NEEDS that is not JSON" "not json"

# ---------------------------------------------------------------------------------------
# --plan: the job plan, in a repository of its own with an origin. The stand-in gh gives one run on the old
# head, with the jobs of JOBS.
seed="$tmp/seed"
git init -q -b main "$seed" || exit 1
mkdir -p "$seed/scripts/lib" "$seed/.github/workflows" "$seed/src"
cp "$root/scripts/check-integration.sh" "$seed/scripts/check-integration.sh"
cp "$root/scripts/lib/git-env.sh" "$seed/scripts/lib/git-env.sh"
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
# "<leg>:<conclusion>".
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
    jq -n --arg jobs "$JOBS" '[$jobs | split(" ")[] | split(":")
      | {name: "range (\(.[0]))", status: "completed", conclusion: .[1]}] + [{name: "integration", conclusion: "success"}]
      | {total_count: length, jobs: .}'
    ;;
  *) echo "stand-in gh: unexpected call: $*" >&2; exit 1 ;;
esac
STAND_IN
chmod +x "$tmp/plan-bin/gh"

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
# request on main_2 unless an assignment says otherwise. The checkout is the head.
all_passed="newest:success older:success domain:success"
plan() {
  local name=$1 want head=$5 out rc=0
  want="$(printf 'run=%s\nreason=%s\nlegs=%s' "$2" "$3" "$4")"
  shift 5
  : >"$tmp/gh.log"
  git -C "$planned" checkout -q --detach "$head" || exit 1
  out="$(cd "$planned" && env PATH="$tmp/plan-bin:$PATH" GH_LOG="$tmp/gh.log" GH_REPO=o/real GH_TOKEN=x \
    EVENT_NAME=pull_request BASE_REF=main BASE_SHA="$main_2" HEAD_SHA="$head" BEFORE_SHA="$before" \
    RUN="completed success" JOBS="$all_passed" "$@" bash scripts/check-integration.sh --plan 2>"$tmp/plan.err")" || rc=$?
  # The legs by name: the rest of each entry goes to the matrix as it is.
  out="$(sed -n '/^legs=/!p' <<<"$out"
    printf 'legs=%s' "$(sed -n 's/^legs=//p' <<<"$out" | jq -r 'map(.leg) | join(",")' 2>/dev/null)")"
  if [ "$rc" = 0 ] && [ "$out" = "$want" ]; then
    echo "ok: the plan of $name"
  else
    echo "FAIL: the plan of $name: exit $rc, got:"
    printf '%s\nwant:\n%s\n' "$out" "$want" | sed 's/^/  /'
    sed 's/^/  | /' "$tmp/plan.err"
    failures=$((failures + 1))
  fi
}
every=newest,older,domain
before="$(commit_on "$main_1" src/new.rs)"
head="$(commit_on "$main_2" src/new.rs)"
plan "a clean rebase of a head that passed" no "carried $before" "$every" "$head"
plan "a rebase after a failed run" yes heavy "$every" "$head" RUN="completed failure"
plan "a rebase during a run" yes heavy "$every" "$head" RUN="in_progress"
plan "a rebase of a head with no run" yes heavy "$every" "$head" RUN=none
plan "a gh error on the run" yes heavy "$every" "$head" RUN=error
plan "a gh error on the jobs" yes heavy "$every" "$head" JOBS=error
plan "an old run without a leg that the new head needs" yes heavy "$every" "$head" JOBS="newest:success older:success"
plan "an old run that was light" yes heavy "$every" "$head" JOBS="newest:skipped older:skipped domain:skipped"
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

plan "a schedule" yes "every leg, for the event schedule" "$every" "$main_2" EVENT_NAME=schedule BASE_SHA= HEAD_SHA= BEFORE_SHA=
plan "a light change" no light "$every" "$(commit_on "$main_2" docs/a.txt README.md)" BEFORE_SHA=
plan "a light change in the merge queue" no light "$every" "$(commit_on "$main_2" README.md)" EVENT_NAME=merge_group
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
  plan "a change of $file, which the domain range cannot read" yes heavy newest,older "$(commit_on "$main_2" "$file")" BEFORE_SHA=
done

if [ "$failures" -ne 0 ]; then
  echo "test_check_integration.sh: $failures case(s) failed"
  exit 1
fi
echo "test_check_integration.sh: all cases passed"
