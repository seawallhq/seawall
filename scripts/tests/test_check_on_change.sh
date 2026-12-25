#!/usr/bin/env bash
# Tests which shell tests scripts/check.sh leaves out. A test with the line "check.sh runs this test when one of
# these changes: <paths>" runs only when such a path differs from the merge base with origin/main, or with
# SEAWALL_CHECK_ALL=true. The real check.sh runs in a temporary repository without Rust code, with stand-ins for
# the other tools. Last, it checks that the line of each real test names the files that the test reads.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
unset SEAWALL_CHECK_ALL
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

work="$(mktemp -d "${TMPDIR:-/tmp}/check-on-change.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
for cmd in shellcheck gitleaks; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$work/bin/$cmd"
done
chmod +x "$work/bin"/*

repo="$work/repo"
git init -q -b main "$repo" && cd "$repo" || exit 1
mkdir -p scripts/tests/lib scripts/lib range .github/workflows
cp "$root/scripts/check.sh" scripts/check.sh
printf 'raise SystemExit(0)\n' >scripts/check_docs.py
for file in range/up.sh range/down.sh scripts/tool.sh scripts/lib/a.sh scripts/tests/lib/b.sh .github/workflows/ci.yml other.txt; do
  echo "# $file" >"$file"
done
line="# check.sh runs this test when one of these changes:"
printf '%s range/ scripts/tool.sh\necho "RAN sometimes"\n' "$line" >scripts/tests/test_sometimes.sh
echo 'echo "RAN always"' >scripts/tests/test_always.sh
git add -A && git commit -qm base && git update-ref refs/remotes/origin/main HEAD || exit 1

failures=0
# check <name> <want: runs, left-out or fails> [<env assignment>...]: runs check.sh, then puts the repository back.
check() {
  local name=$1 want=$2 out last got=left-out
  shift 2
  out="$(env PATH="$work/bin:$PATH" "$@" bash scripts/check.sh 2>&1)"
  last="$(tail -n 1 <<<"$out")"
  if [[ "$last" != "check.sh: PASS "* ]]; then
    got=fails
  elif grep -qx "RAN sometimes" <<<"$out"; then
    got=runs
  elif ! grep -q "^SKIP .*scripts/tests/test_sometimes.sh" <<<"$out"; then
    got="left out with no SKIP line"
  fi
  if [ "$got" != "$want" ] || [[ "$last" == *tool-skips* ]] || { [ "$want" != fails ] && ! grep -qx "RAN always" <<<"$out"; }; then
    echo "FAIL check on change ($name): $got, want $want:"
    printf '%s\n' "$out" | sed 's/^/  | /'
    failures=$((failures + 1))
  fi
  git reset -q --hard refs/remotes/origin/main 2>/dev/null || git reset -q --hard "$base" || exit 1
  git clean -qfd
}
base="$(git rev-parse HEAD)"

check "no change" left-out
check "everything" runs SEAWALL_CHECK_ALL=true
echo x >>other.txt && git commit -qam change
check "a change of another file" left-out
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
check "a path that does not exist" fails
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
