#!/usr/bin/env bash
# Tests scripts/check-integration.sh in a temporary repository with stub range/up.sh,
# range/test-inspect.sh, range/test-fixes.sh and range/down.sh and a stub cargo first on PATH, which record
# their calls, so it builds nothing and starts no virtual machine. Step 1: a change of Markdown
# files, docs/ or .claude/ only is light and calls no stub; any other change, a rename of a heavy file to a light path, an all-zero base, an unknown
# base and a missing base are heavy. Step 2: every heavy case first calls cargo run --locked -p xtask -- helper-test
# --target aarch64-unknown-linux-musl from the repository root, then the range stubs run in order,
# with the cargo run of the range-test case refused-forced after test-fixes.sh, the case signed-plans
# with --out <dir>/signed-plans-record after it, then the conform step: the cargo run of record-trace and
# a stub everystate conform for each trace of the record, then the cargo run of record-trace
# --signed-plans and a stub everystate conform of its trace against SignedPlans.tla;
# a failing helper-test prints "FAIL aarch64", calls no range stub and keeps <dir>/logs/ and
# <dir>/fixes-record/; a failed test-inspect.sh calls
# down.sh and not test-fixes.sh, a failed test-fixes.sh calls down.sh and no range-test, a failed
# refused-forced call fails as range-test, calls down.sh and no signed-plans, a failed signed-plans
# call calls down.sh and no conform, a conform that does not conform fails as conform and calls down.sh,
# and so do a signed-plans trace that does not conform and a missing signed-plans trace,
# a missing or other everystate fails setup and calls nothing, a failed up.sh calls no other
# stub, and an existing <dir>/run/ calls neither cargo nor a stub. An <dir>/fixes-record/ and an
# <dir>/signed-plans-record/ of an earlier run are removed before up.sh. The light and heavy cases run once more with GIT_DIR set to another repository,
# as inside a git hook.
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
mkdir -p "$work/scripts/lib" "$work/range" "$work/docs" "$work/.claude" "$work/src"
cp "$root/scripts/check-integration.sh" "$work/scripts/check-integration.sh"
cp "$root/scripts/lib/git-env.sh" "$work/scripts/lib/git-env.sh"
for stub in up down test-inspect test-fixes; do
  cat >"$work/range/$stub.sh" <<EOF
#!/usr/bin/env bash
echo "$stub \$*" >>"\$STUB_CALLS"
[ "\${STUB_FAIL:-}" != "$stub" ]
EOF
  chmod +x "$work/range/$stub.sh"
done
# The cargo of the helper-test and the range-test steps, first on PATH. STUB_FAIL=cargo fails the
# helper-test, STUB_FAIL=range-test fails the call of the case refused-forced and
# STUB_FAIL=signed-plans the call of the case signed-plans: the stub tells them apart by --case.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "cargo $* in $PWD" >>"$STUB_CALLS"
case "${STUB_FAIL:-}:$*" in
  cargo:*helper-test* | range-test:*range-test*"--case refused-forced"* | signed-plans:*range-test*"--case signed-plans"*) exit 1 ;;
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
  if [ "${STUB_FAIL:-}" = version ]; then echo "everystate 0.4.12"; else echo "everystate 0.4.13"; fi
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
range_test_call="cargo run --locked --release -p range-test -- --run $tmp/range-dir/run --case refused-forced in $work_root"
signed_plans_call="cargo run --locked --release -p range-test -- --run $tmp/range-dir/run --case signed-plans --out $tmp/range-dir/signed-plans-record in $work_root"
range_prefix="${cargo_call}up ;test-inspect $tmp/range-dir/run;test-fixes $tmp/range-dir/run $tmp/range-dir/fixes-record;$range_test_call;"
before_conform="${range_prefix}$signed_plans_call;"
traces="$tmp/range-dir/traces"
conform_calls="cargo run --locked --release -p record-trace -- $tmp/range-dir/fixes-record $traces in $work_root;\
everystate conform -config specs/Record.conform.cfg -hidden 3 -trace $traces/pa.record.jsonl specs/Record.tla in $work_root;\
everystate conform -config specs/FixFlow.conform.cfg -hidden 12 -trace $traces/pa.fixflow.jsonl specs/FixFlow.tla in $work_root;"
signed_convert="cargo run --locked --release -p record-trace -- --signed-plans $tmp/range-dir/signed-plans-record/signed-plans.jsonl $traces in $work_root;"
signed_conform="everystate conform -config specs/SignedPlans.conform.cfg -hidden 1 -trace $traces/signed-plans.signedplans.jsonl specs/SignedPlans.tla in $work_root;"
range_calls="${before_conform}${conform_calls}${signed_convert}${signed_conform}down ;"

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
expect "a failing test-inspect.sh calls down.sh and not test-fixes.sh" "$base_sha" 1 "check-integration.sh: FAIL test-inspect" \
  "${cargo_call}up ;test-inspect $tmp/range-dir/run;down ;" STUB_FAIL=test-inspect
expect "a failing test-fixes.sh calls down.sh and no range-test" "$base_sha" 1 "check-integration.sh: FAIL test-fixes" \
  "${cargo_call}up ;test-inspect $tmp/range-dir/run;test-fixes $tmp/range-dir/run $tmp/range-dir/fixes-record;down ;" STUB_FAIL=test-fixes
expect "a failing refused-forced call fails as range-test, calls down.sh and no signed-plans" "$base_sha" 1 \
  "check-integration.sh: FAIL range-test" "${range_prefix}down ;" STUB_FAIL=range-test
expect "a failing signed-plans call calls down.sh and no conform" "$base_sha" 1 "check-integration.sh: FAIL signed-plans" \
  "${before_conform}down ;" STUB_FAIL=signed-plans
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
expect "a failing up.sh calls no other stub" "$base_sha" 1 "check-integration.sh: FAIL up" "${cargo_call}up ;" STUB_FAIL=up
expect "a failing down.sh fails the check" "$base_sha" 1 "check-integration.sh: FAIL down" "$range_calls" STUB_FAIL=down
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
