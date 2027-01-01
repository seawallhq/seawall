#!/usr/bin/env bash
# Tests what scripts/check.sh runs at the same time: the pool of the TLA+ specs and the shell tests, and the groups of
# the step shellcheck. The faults it finds: a test or a file that is left out or runs twice, a failure or a killed
# program that the step does not see, a finding that only one call for all files gives, a slow test that starts last, and a
# test that starts after the end of check.sh.
# The real check.sh runs in a temporary repository without Rust code, with stand-ins for the other tools.
#
# check.sh runs this test when one of these changes: scripts/check.sh scripts/tests/
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
# The run that starts this test can have these set.
unset SEAWALL_CHECK_ALL SEAWALL_CHECK_SELECT SEAWALL_CHECK_COMPILE_ONLY SEAWALL_CHECK_FRESH SEAWALL_CHECK_PART \
  SEAWALL_CHECK_RECORD
# With CI set, check.sh stores no pass, and it runs everything.
export CI=true GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

work="$(mktemp -d "${TMPDIR:-/tmp}/check-parallel.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
REAL_XARGS="$(command -v xargs)" && REAL_SORT="$(command -v sort)" && REAL_SHELLCHECK="$(command -v shellcheck)" || exit 1
RAN="$work/ran"
export REAL_XARGS REAL_SORT REAL_SHELLCHECK RAN
mkdir "$work/bin" "$work/one" "$work/record"
printf '#!/usr/bin/env bash\necho 1.0\n' | tee "$work/bin/gitleaks" >"$work/bin/shellcheck"
# The stand-in for the specs does what SPECS says.
cat >"$work/bin/everystate" <<'EOF'
#!/usr/bin/env bash
[ "$1" != --version ] || { echo "everystate 0.4.14"; exit 0; }
echo specs >>"$RAN"
echo "output of the specs"
eval "${SPECS:-}"
EOF
# One program at a time, so that the order of the starts is exact.
cat >"$work/one/xargs" <<'EOF'
#!/usr/bin/env bash
args=()
while [ "$#" -gt 0 ]; do
  [ "$1" != -P ] || { shift 2; continue; }
  args+=("$1")
  shift
done
exec "$REAL_XARGS" -P 1 "${args[@]}"
EOF
# Each call notes its files, one line for each, in a file of its own. A call with the file of KILL_AT is killed.
cat >"$work/record/shellcheck" <<'EOF'
#!/usr/bin/env bash
[ "$1" != --version ] || { echo 1.0; exit 0; }
printf '%s\n' "$@" >"$RAN.call.$$"
for file in "$@"; do
  [ "$file" != "${KILL_AT:-}" ] || kill -9 $$
done
EOF
chmod +x "$work"/bin/* "$work/one/xargs" "$work/record/shellcheck"

repo="$work/repo"
git init -q -b main "$repo" && cd "$repo" || exit 1
mkdir -p scripts/tests specs
cp "$root/scripts/check.sh" scripts/check.sh
printf 'raise SystemExit(0)\n' >scripts/check_docs.py
echo '{}' >specs/suite.json

failures=0
fail() {
  echo "FAIL check parallel ($name): $1"
  printf '%s\n' "$out" | sed 's/^/  | /'
  failures=$((failures + 1))
}
# run_check <want> [<env assignment>...]: runs check.sh and compares the start of its last line.
run_check() {
  local want="check.sh: $1" status=0 last
  shift
  rm -f "$RAN"*
  : >"$RAN"
  out="$(env PATH="$work/bin:$PATH" "$@" bash scripts/check.sh 2>&1)" || status=$?
  last="$(tail -n 1 <<<"$out")"
  [[ "$last" == "$want"* ]] || fail "the last line is '$last', want '$want'"
  if [[ "$want" == "check.sh: PASS"* ]]; then
    [ "$status" -eq 0 ] || fail "exit $status"
  else
    [ "$status" -ne 0 ] || fail "exit 0"
  fi
}
has() { grep -qE -- "$1" <<<"$out" || fail "no line '$1'"; }

# ---------------------------------------------------------------------------------------
# The pool. Every shell test writes its name to RAN and does what the variable DO_<name> says.
read -r -d '' -a slow < <(sed -n 's/^slow_tests+*="\([^"]*\)"$/\1/p' "$root/scripts/check.sh")
name="the list slow_tests"
out=""
[ "${#slow[@]}" -ge 3 ] || fail "it has ${#slow[@]} names"
for test in ${slow[@]+"${slow[@]}"}; do
  [ -f "$root/scripts/tests/$test.sh" ] || fail "there is no scripts/tests/$test.sh"
done
[ -z "$(printf '%s\n' "${slow[@]}" | sort | uniq -d)" ] || fail "a name stands there twice"

last=$((${#slow[@]} - 1))
for test in test_a test_b test_z "${slow[0]}" "${slow[1]}" "${slow[last]}"; do
  cat >"scripts/tests/$test.sh" <<EOF
echo $test >>"\$RAN"
echo "output of $test"
eval "\${DO_$test:-}"
EOF
done
git add -A && git commit -qm base || exit 1

name="the order of the starts"
run_check PASS PATH="$work/one:$work/bin:$PATH"
want="$(printf '%s\n' specs "${slow[0]}" "${slow[1]}" "${slow[last]}" test_a test_b test_z)"
[ "$(cat "$RAN")" = "$want" ] || fail "it is: $(tr '\n' ' ' <"$RAN")"
name="the order of the output"
want="$(echo "the specs" && printf '%s\n' scripts/tests/*.sh | sed 's|.*/||; s|\.sh$||')"
[ "$(sed -n 's/^output of //p' <<<"$out")" = "$want" ] || fail "want the output of: $want"

# Each of the five waits until all five run. A limit stops a run whose programs do not run beside each other.
name="the specs and four shell tests at a time"
# shellcheck disable=SC2016 # The test expands it.
meet='for _ in $(seq 1 600); do [ "$(wc -l <"$RAN")" -lt 5 ] || exit 0; sleep 0.1; done; exit 1'
run_check PASS SPECS="$meet" DO_test_a="$meet" "DO_${slow[0]}=$meet" "DO_${slow[1]}=$meet" "DO_${slow[last]}=$meet"
[ "$(sort "$RAN" | uniq -d)" = "" ] && [ "$(wc -l <"$RAN")" -eq 7 ] || fail "these ran: $(tr '\n' ' ' <"$RAN")"

name="a test that never gets into the pool"
mkdir "$work/no-sort" || exit 1
cat >"$work/no-sort/sort" <<'EOF'
#!/usr/bin/env bash
[[ " $* " != *" -k1,1n "* ]] || exit 1
exec "$REAL_SORT" "$@"
EOF
chmod +x "$work/no-sort/sort"
run_check "FAIL shell-tests (scripts/tests/test_a.sh)" PATH="$work/no-sort:$work/bin:$PATH"

name="the seconds of each test"
run_check PASS DO_test_b="sleep 3"
has '^check\.sh: ([3-9]|[1-9][0-9]+) s, exit 0: scripts/tests/test_b\.sh$'
[ "$(grep -cE '^check\.sh: [0-9]+ s, exit 0: (specs|scripts/tests/test_[a-z_]+\.sh)$' <<<"$out")" -eq 7 ] ||
  fail "not every program has a line"

name="a test that fails"
run_check "FAIL shell-tests (scripts/tests/${slow[1]}.sh)" PATH="$work/one:$work/bin:$PATH" "DO_${slow[1]}=exit 3"
has "^output of ${slow[1]}$"
has "^check\\.sh: [0-9]+ s, exit 3: scripts/tests/${slow[1]}\\.sh$"
[ "$(cat "$RAN")" = "$(printf '%s\n' specs "${slow[0]}" "${slow[1]}")" ] || fail "another test started: $(tr '\n' ' ' <"$RAN")"
name="a test that fails last"
run_check "FAIL shell-tests (scripts/tests/test_z.sh)" DO_test_z="sleep 1; exit 1"
name="a test that is killed"
# shellcheck disable=SC2016 # The test expands it.
run_check "FAIL shell-tests (scripts/tests/test_z.sh)" DO_test_z='kill -9 $$'
# The test before the last one, so that only the missing exit code of test_z can show it.
name="a test whose runner is killed"
# shellcheck disable=SC2016
run_check "FAIL shell-tests (scripts/tests/test_z.sh)" PATH="$work/one:$work/bin:$PATH" DO_test_z='kill -9 $PPID'
name="specs that fail"
run_check "FAIL specs" PATH="$work/one:$work/bin:$PATH" SPECS="exit 1"
has "^output of the specs$"
[ "$(cat "$RAN")" = specs ] || fail "a shell test started: $(tr '\n' ' ' <"$RAN")"
name="specs that are killed"
# shellcheck disable=SC2016
run_check "FAIL specs" SPECS='kill -9 $$'

# A time limit can end check.sh alone. Its own process group shows when the last program of the pool has ended.
name="check.sh is ended while the pool runs"
# shellcheck disable=SC2016 # The test expands it.
hold='for _ in $(seq 1 600); do [ ! -e "$RAN.go" ] || exit 0; sleep 0.1; done; exit 1'
rm -f "$RAN"*
: >"$RAN"
mkdir "$work/ended" || exit 1
env PATH="$work/bin:$PATH" TMPDIR="$work/ended" SPECS="$hold" DO_test_a="$hold" "DO_${slow[0]}=$hold" \
  "DO_${slow[1]}=$hold" "DO_${slow[last]}=$hold" python3 -c '
import os
os.setpgid(0, 0)
os.execvp("bash", ["bash", "scripts/check.sh"])' >"$work/terminated" 2>&1 &
check=$!
for _ in $(seq 1 600); do
  [ "$(wc -l <"$RAN")" -lt 5 ] || break
  sleep 0.1
done
kill -TERM "$check"
status=0
wait "$check" 2>/dev/null || status=$?
: >"$RAN.go"
for _ in $(seq 1 300); do
  kill -0 -- "-$check" 2>/dev/null || break
  sleep 0.1
done
out="$(cat "$work/terminated")"
[ "$status" -eq 143 ] || fail "exit $status"
! kill -9 -- "-$check" 2>/dev/null || fail "a program of the pool goes on"
[ "$(wc -l <"$RAN")" -eq 5 ] || fail "these ran: $(tr '\n' ' ' <"$RAN")"

# ---------------------------------------------------------------------------------------
# The groups of shellcheck.
rm -rf specs scripts/tests
mkdir -p lib .githooks
for n in 1 2 3 4 5 6 7 8 9; do
  { echo '#!/usr/bin/env bash'; for ((i = 0; i < n * 5; i++)); do echo "echo line $i"; done; } >"s$n.sh"
done
cp s1.sh .githooks/hook
cp s1.sh "with space.sh"
printf '# shellcheck shell=bash\nexport shared=1\n' >lib/shared.sh
# shellcheck disable=SC2016 # The text of the files.
printf '#!/usr/bin/env bash\n. lib/shared.sh\necho "$shared"\n' | tee s1.sh >s9.sh
git add -A && git commit -qm shellcheck || exit 1

name="every file, once"
run_check PASS PATH="$work/record:$work/bin:$PATH"
calls=("$RAN".call.*)
[ "${#calls[@]}" -eq 4 ] || fail "${#calls[@]} calls"
[ "$(cat "$RAN".call.* | grep -vx lib/shared.sh | sort)" = "$(git ls-files '*.sh' '.githooks/*' | grep -vx lib/shared.sh | sort)" ] ||
  fail "the files are: $(cat "$RAN".call.* | sort | tr '\n' ' ')"
[ "$(grep -lx lib/shared.sh "$RAN".call.* | wc -l)" -eq 4 ] || fail "a group lacks the file that others read"
name="one file"
git rm -q --cached -r . && git add scripts/check.sh scripts/check_docs.py && mkdir "$work/away" && mv s*.sh "with space.sh" lib .githooks "$work/away/" || exit 1
run_check PASS PATH="$work/record:$work/bin:$PATH"
[ "$(cat "$RAN".call.*)" = scripts/check.sh ] || fail "the files are: $(cat "$RAN".call.*)"
mv "$work"/away/s*.sh "$work/away/with space.sh" "$work/away/lib" "$work/away/.githooks" . || exit 1
for file in s1.sh s5.sh s8.sh scripts/check.sh lib/shared.sh; do
  name="shellcheck is killed at $file"
  run_check "FAIL shellcheck" PATH="$work/record:$work/bin:$PATH" KILL_AT="$file"
done

# A sort that loses the last file of the list and fails.
mkdir "$work/short-sort" || exit 1
cat >"$work/short-sort/sort" <<'EOF'
#!/usr/bin/env bash
[ "$*" = -rn ] || exec "$REAL_SORT" "$@"
"$REAL_SORT" "$@" | sed '$d'
exit 1
EOF
chmod +x "$work/short-sort/sort"
name="a file that gets into no group"
run_check "FAIL shellcheck" PATH="$work/short-sort:$work/record:$work/bin:$PATH"
has '^shellcheck: [0-9]+ of [0-9]+ files are in a group$'

# Ctrl-C goes to the whole process group. python3 starts check.sh in its own one, with SIGINT as in a terminal.
name="Ctrl-C while shellcheck runs"
mkdir "$work/long" "$work/tmp" || exit 1
cat >"$work/long/shellcheck" <<'EOF'
#!/usr/bin/env bash
[ "$1" != --version ] || { echo 1.0; exit 0; }
echo "$$" >>"$RAN"
exec sleep 300
EOF
chmod +x "$work/long/shellcheck"
: >"$RAN"
PATH="$work/long:$work/bin:$PATH" TMPDIR="$work/tmp" python3 -c '
import os, signal, sys
os.setpgid(0, 0)
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("bash", ["bash", "scripts/check.sh"])' >"$work/interrupted" 2>&1 &
check=$!
for _ in $(seq 1 600); do
  [ "$(wc -l <"$RAN")" -lt 4 ] || break
  sleep 0.1
done
kill -INT -- "-$check"
# A group that goes on would hold check.sh, or stay behind when it ends.
for _ in $(seq 1 300); do
  kill -0 "$check" 2>/dev/null || break
  sleep 0.1
done
left=""
while read -r pid; do
  ! kill -0 "$pid" 2>/dev/null || left+=" $pid"
done <"$RAN"
kill -9 -- "-$check" 2>/dev/null
status=0
wait "$check" || status=$?
out="$(cat "$work/interrupted")"
[ "$(wc -l <"$RAN")" -eq 4 ] || fail "$(wc -l <"$RAN") groups started"
[ -z "$left" ] || fail "these shellcheck processes go on:$left"
[ "$status" -ne 0 ] || fail "exit 0"
[ -z "$(ls "$work/tmp")" ] || fail "these files stay: $(ls "$work/tmp")"

# The real shellcheck, without the long check.sh in its list.
rm "$work/bin/shellcheck"
printf 'scripts/check.sh\n' >.git/info/exclude
git rm -q --cached scripts/check.sh
name="no finding"
run_check PASS
name="the findings of one call"
# shellcheck disable=SC2016 # The findings.
{
  echo 'echo $1' >>s2.sh
  echo 'echo $1' >>s7.sh
  echo 'echo $1' >>lib/shared.sh
  echo 'echo $1' >>.githooks/hook
  echo '. ./outside' >>s8.sh
}
echo 'shared=2' >outside
run_check "FAIL shellcheck"
# places: the file and the line of each finding, with its code.
places() { awk '/^In / { place = $0 } match($0, /SC[0-9]+ /) && /\^/ { print place, substr($0, RSTART, RLENGTH) }' | sort -u; }
files=()
while IFS= read -r file; do
  files+=("$file")
done < <(git ls-files --cached --others --exclude-standard '*.sh' '.githooks/*')
want="$("$REAL_SHELLCHECK" "${files[@]}" | places)"
[ "$(grep -c SC2086 <<<"$want")" -eq 4 ] && [ "$(grep -c SC1091 <<<"$want")" -eq 1 ] || fail "one call finds: $want"
[ "$(places <<<"$out")" = "$want" ] || fail "want these findings: $want"

[ "$failures" -eq 0 ] || exit 1
echo "test_check_parallel: ok"
