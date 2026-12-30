#!/usr/bin/env bash
# Tests which shell tests scripts/check.sh leaves out, and when it reuses its own pass. A test with the line "check.sh runs this test when one of
# these changes: <paths>" runs only when such a path differs from the merge base with origin/main, or with
# SEAWALL_CHECK_ALL=true. A second run of a commit that passed runs only the fast steps, and any doubt about the
# stored pass runs the checks again (CONTRIBUTING.md, "Reuse of a pass"). The real check.sh runs in a temporary repository without Rust code, with stand-ins for
# the other tools. Last, it checks that the line of each real test names the files that the test reads.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
# The run that starts this test can have these set.
unset SEAWALL_CHECK_ALL SEAWALL_CHECK_SELECT SEAWALL_CHECK_COMPILE_ONLY SEAWALL_CHECK_FRESH CI
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

work="$(mktemp -d "${TMPDIR:-/tmp}/check-on-change.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/no-hash"
for cmd in shellcheck gitleaks; do
  cat >"$work/bin/$cmd" <<'EOF'
#!/usr/bin/env bash
echo "${STAND_IN_VERSION-1.0}"
EOF
done
# A git that cannot build a key. Every other command is the real one.
REAL_GIT="$(command -v git)" || exit 1
export REAL_GIT
cat >"$work/no-hash/git" <<'EOF'
#!/usr/bin/env bash
[ "$1" != hash-object ] || exit 1
exec "$REAL_GIT" "$@"
EOF
chmod +x "$work/bin"/* "$work/no-hash/git"

repo="$work/repo"
git init -q -b main "$repo" && cd "$repo" || exit 1
# A person can have this setting. An untracked file must count all the same.
git config --local status.showUntrackedFiles no
mkdir -p scripts/tests/lib scripts/lib range .github/workflows
cp "$root/scripts/check.sh" scripts/check.sh
printf 'raise SystemExit(0)\n' >scripts/check_docs.py
for file in range/up.sh range/down.sh scripts/tool.sh scripts/lib/a.sh scripts/tests/lib/b.sh .github/workflows/ci.yml other.txt; do
  echo "# $file" >"$file"
done
line="# check.sh runs this test when one of these changes:"
printf '%s range/ scripts/tool.sh\necho "RAN sometimes"\n' "$line" >scripts/tests/test_sometimes.sh
# IN_RUN is what a row does in the middle of its run.
cat >scripts/tests/test_always.sh <<'EOF'
echo "RAN always"
eval "${IN_RUN:-}"
EOF
git add -A && git commit -qm base && git update-ref refs/remotes/origin/main HEAD || exit 1

failures=0
# check <name> <want> [<env assignment>...]: runs check.sh, sets out, then puts the repository back. <want> is runs
# or left-out for a run with or without the test "sometimes", reused, or "FAIL <step>".
check() {
  local name=$1 want=$2 last head got=left-out
  shift 2
  head="$(git rev-parse HEAD)"
  out="$(env PATH="$work/bin:$PATH" "$@" bash scripts/check.sh 2>&1)"
  last="$(tail -n 1 <<<"$out")"
  if [[ "$last" != "check.sh: PASS "* ]]; then
    got="${last#check.sh: }"
  elif grep -qE '^check\.sh: reuses the pass of 20[0-9TZ:-]+, SEAWALL_CHECK_FRESH=true runs the checks again$' <<<"$out" &&
    [ "$last" = "check.sh: PASS $head" ] && ! grep -q "^RAN " <<<"$out"; then
    got=reused
  elif grep -qx "RAN sometimes" <<<"$out"; then
    got=runs
  elif ! grep -q "^SKIP .*scripts/tests/test_sometimes.sh" <<<"$out"; then
    got="left out with no SKIP line"
  fi
  if [ "$got" != "$want" ] ||
    { [[ "$want" =~ ^(runs|left-out)$ ]] && ! grep -qx "RAN always" <<<"$out"; }; then
    echo "FAIL check on change ($name): $got, want $want:"
    printf '%s\n' "$out" | sed 's/^/  | /'
    failures=$((failures + 1))
  fi
  # The merge queue would take a pass with this line for a run of every step.
  if [[ "$got" =~ ^(reused|left-out|COMPILED.*)$ ]] && grep -q "every step ran" <<<"$out"; then
    echo "FAIL check on change ($name): it says that every step ran"
    failures=$((failures + 1))
  fi
  git reset -q --hard refs/remotes/origin/main 2>/dev/null || git reset -q --hard "$base" || exit 1
  git clean -qfd
}
base="$(git rev-parse HEAD)"

check "no change" left-out
store=.git/seawall-check
stored=("$store"/*)
pass="${stored[0]}"
check "a second run" reused
# The store holds nothing about the machine or its user.
if [ "$(sed -E 's/^passed [0-9]+ 20[0-9-]+T[0-9:]+Z$/passed <time>/' "$pass")" != "check.sh pass 2
key ${pass##*/}
passed <time>" ]; then
  echo "FAIL check on change: the stored pass has another form:"
  sed 's/^/  | /' "$pass"
  failures=$((failures + 1))
fi
# Each size has a pass of its own, and no size takes the pass of another one.
check "everything" runs SEAWALL_CHECK_SELECT=false
check "the full size" runs SEAWALL_CHECK_ALL=true
check "everything, again" reused SEAWALL_CHECK_SELECT=false
rm -f "$pass"
check "a selected run with only the passes of the other sizes" left-out
check "a failed run of everything" "FAIL shell-tests (scripts/tests/test_always.sh)" SEAWALL_CHECK_SELECT=false \
  SEAWALL_CHECK_FRESH=true IN_RUN=false
check "a selected run after a failed run of everything" left-out
# A run that only compiles tells nothing about the tests.
check "a run that only compiles" "COMPILED $base" SEAWALL_CHECK_COMPILE_ONLY=true SEAWALL_CHECK_FRESH=true
if grep -q -e "^RAN " -e "check.sh: PASS" <<<"$out"; then
  echo "FAIL check on change: a run that only compiles ran a test or printed a pass"
  failures=$((failures + 1))
fi
check "a selected run after one that only compiles" reused
echo x >>other.txt && git commit -qam change && other="$(git rev-parse HEAD)"
check "a change of another file" left-out
git update-ref refs/remotes/origin/main "$other" && git reset -q --hard "$other"
check "another merge base" left-out
git update-ref refs/remotes/origin/main "$base" && git reset -q --hard "$base"

# Each row below starts with a stored pass of the first commit.
check "CI is set" runs CI=true
check "CI asks for a selection" left-out CI=true SEAWALL_CHECK_SELECT=true
check "SEAWALL_CHECK_SELECT has another value" runs SEAWALL_CHECK_SELECT=yes
check "SEAWALL_CHECK_FRESH" left-out SEAWALL_CHECK_FRESH=true
check "another tool version" left-out STAND_IN_VERSION=2.0
check "a tool without a version" left-out STAND_IN_VERSION=
check "a tool without a version, again" left-out STAND_IN_VERSION=
check "a git hash-object that fails" left-out PATH="$work/no-hash:$work/bin:$PATH"
check "a failed fresh run" "FAIL shell-tests (scripts/tests/test_always.sh)" SEAWALL_CHECK_FRESH=true IN_RUN=false
check "the run after a failed fresh run" left-out
check "a run that leaves an untracked file" left-out SEAWALL_CHECK_FRESH=true IN_RUN="touch new.txt"
check "the run after an untracked file" left-out
check "a commit during the run" left-out SEAWALL_CHECK_FRESH=true IN_RUN="git commit -q --allow-empty -m new"
check "the run after a commit during the run" left-out
printf 'check.sh pass 2\nkey %s\n' "${pass##*/}" >"$pass"
check "a cut-off store file" left-out
# set_age <seconds>: gives the stored pass this age.
set_age() {
  sed "s/^passed [0-9]*/passed $(($(date +%s) - $1))/" "$pass" >"$work/pass" && cp "$work/pass" "$pass"
}
set_age 86460
check "a pass older than 24 hours" left-out
set_age -3600
check "a pass from the future" left-out
rm -f "$pass" && mkdir "$pass"
check "a store entry that is a folder" "FAIL pass-store"
rm -rf "$store" && : >"$store"
check "a store that cannot be written" left-out
if ! grep -q "^check.sh: the pass is not stored" <<<"$out"; then
  echo "FAIL check on change: a store that cannot be written gives no message"
  failures=$((failures + 1))
fi
rm -f "$store" && mkdir "$store" && touch -t 202001010000 "$store/old"
check "old files are removed" left-out
if [ -e "$store/old" ]; then
  echo "FAIL check on change: a file older than 24 hours is still in the store"
  failures=$((failures + 1))
fi

for file in range/up.sh scripts/tool.sh scripts/tests/test_sometimes.sh scripts/check.sh scripts/lib/a.sh \
  scripts/tests/lib/b.sh .github/workflows/ci.yml; do
  echo "# x" >>"$file" && git commit -qam change
  check "a commit that changes $file" runs
done
echo "# x" >>range/up.sh
check "a change that is not committed" runs
echo "# x" >>range/up.sh && git add range/up.sh
check "a change that is staged" runs
echo x >range/new.sh
check "a file that Git does not track" runs
git mv range/up.sh up.sh && git commit -qm rename
check "a file that moved out of a named folder" runs
git mv scripts/tool.sh scripts/tool2.sh && git commit -qm rename && git update-ref refs/remotes/origin/main HEAD
check "a path that does not exist" "FAIL shell-tests (scripts/tests/test_sometimes.sh)"
git update-ref -d refs/remotes/origin/main && git reset -q --hard "$base"
check "no origin/main" runs

# The lines of the real tests: each names every file that its test reads by "$root/<path>". A path with a glob or a
# variable counts up to there. A file that a test reads in another way is not seen here.
for test in "$root"/scripts/tests/test_*.sh; do
  named="$(sed -n "s/^$line *//p" "$test")"
  [ -n "$named" ] || continue
  read -r -d '' -a named <<<"$named scripts/tests/lib/ scripts/lib/ .github/workflows/"
  # shellcheck disable=SC2016 # The pattern has the text $root.
  while IFS= read -r file; do
    found=0
    for path in "${named[@]}"; do
      [ "$file" != "$path" ] && [ "$file/" != "$path" ] || found=1
      [[ $path != */ || $file != "$path"* ]] || found=1
      [[ $file != */ || $path != "$file"* ]] || found=1
    done
    if [ "$found" = 0 ]; then
      echo "FAIL check on change: ${test##*/} reads $file, which its line does not name"
      failures=$((failures + 1))
    fi
  done < <(grep -v '^ *#' "$test" | grep -oE '\$root"?/[A-Za-z0-9._/-]+' | sed 's/^[^/]*\///' | sort -u)
done

[ "$failures" -eq 0 ] || exit 1
echo "test_check_on_change: ok"
