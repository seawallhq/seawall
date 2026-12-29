#!/usr/bin/env bash
# Tests scripts/fetch-pinned.sh and the step "Install zig" of ci.yml, which runs it, with a stub curl. The step
# is taken out of the workflow and runs as GitHub runs it. It needs no network.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/fetch-pinned.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_fetch_pinned: FAIL $1"
  failures=$((failures + 1))
}

# The stub curl serves the file $SITES/<host>, or $SITES/any for every host. Any other host is slow: a part of
# the file arrives and the exit code is 28, as for the real curl at its time limit.
mkdir "$work/bin"
cat >"$work/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CALLS"
out=
while [ "$#" -gt 1 ]; do
  [ "$1" != -o ] || out=$2
  shift
done
host=${1#https://}
host=${host%%/*}
for site in "$SITES/$host" "$SITES/any"; do
  [ ! -f "$site" ] || exec cp "$site" "$out"
done
echo part >"$out"
exit 28
EOF
chmod +x "$work/bin/curl"
# An older macOS has only shasum.
if ! command -v sha256sum >/dev/null 2>&1; then
  printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' >"$work/bin/sha256sum"
  chmod +x "$work/bin/sha256sum"
fi
export PATH="$PATH:$work/bin"
export CALLS="$work/calls" SITES="$work/sites" ZIG_VERSION=1.2.3 ZIG_SHA256

# archive <file> <output>: a small archive in the layout of the one of zig. Its zig prints the output.
name="zig-x86_64-linux-$ZIG_VERSION"
archive() {
  mkdir -p "$work/tree/$name"
  printf '#!/bin/sh\necho "%s"\n' "$2" >"$work/tree/$name/zig"
  chmod +x "$work/tree/$name/zig"
  tar -cJf "$1" -C "$work/tree" "$name"
}
archive "$work/good.tar.xz" "the pinned zig"
archive "$work/other.tar.xz" "another zig"
ZIG_SHA256="$(sha256sum <"$work/good.tar.xz" | cut -d' ' -f1)"

awk '
  /^      - / { step = ($0 == "      - name: Install zig"); run = 0; next }
  step && run && /^          / { print substr($0, 11) }
  step && $0 == "        run: |" { run = 1 }' "$root/.github/workflows/ci.yml" >"$work/step.sh"
[ -s "$work/step.sh" ] || {
  echo "test_fetch_pinned: FAIL ci.yml has no step Install zig"
  exit 1
}

# sites [<host> <file>]...: what the stub serves from now on.
sites() {
  rm -rf "$SITES"
  mkdir "$SITES"
  while [ "$#" -gt 0 ]; do
    cp "$2" "$SITES/$1"
    shift 2
  done
  : >"$CALLS"
}
# step: runs the step. Sets code, and temp to its temporary folder.
step() {
  temp="$work/runner"
  rm -rf "$temp"
  mkdir "$temp"
  : >"$work/path"
  code=0
  (cd "$root" && PATH="$work/bin:$PATH" RUNNER_TEMP="$temp" GITHUB_PATH="$work/path" \
    bash --noprofile --norc -eo pipefail "$work/step.sh") >"$work/out" 2>&1 || code=$?
}
# want_zig <case>: the step passed with the pinned zig.
want_zig() {
  [ "$code" = 0 ] || fail "$1: exit $code"
  [ "$(tail -n 1 "$work/out")" = "the pinned zig" ] || fail "$1: the output is '$(cat "$work/out")'"
  [ "$(cat "$work/path")" = "$temp/zig/$name" ] || fail "$1: GITHUB_PATH is '$(cat "$work/path")'"
}
# hosts: the hosts that the last run asked, in order.
hosts() { sed -E 's|.* https://([^/]*)/.*|\1|' "$CALLS"; }

sites ziglang.org "$work/good.tar.xz"
step
want_zig "only ziglang.org answers"
[ "$(hosts | tail -n 1)" = ziglang.org ] || fail "ziglang.org is not the last source"
mirrors="$(hosts | sed '$d' | grep -vx 'ziglang\.org' | sort -u)"
[ "$(printf '%s\n' "$mirrors" | grep -c .)" = 4 ] && [ "$(wc -l <"$CALLS" | tr -d ' ')" = 5 ] ||
  fail "the sources are not 4 mirrors and ziglang.org: $(hosts | tr '\n' ' ')"
limits="$(sed -E 's/.*--max-time ([0-9]+) .*/\1/' "$CALLS" | tr '\n' ' ')"
[ "$limits" = "90 90 90 90 300 " ] || fail "the time limits are $limits"
! grep -qvF -- "--proto =https " "$CALLS" || fail "a call of curl has no --proto =https"

mirror="$(printf '%s\n' "$mirrors" | tail -n 1)"
sites "${mirror:-no-mirror}" "$work/good.tar.xz"
step
want_zig "ziglang.org is slow, only one mirror answers"

sites any "$work/other.tar.xz"
step
[ "$code" != 0 ] || fail "every source has another archive: the step passes"
[ -z "$(find "$temp" -type f)" ] || fail "every source has another archive: a file is left"

# fetch <checksum> [<PATH>]: calls the script with two sources. Sets code.
fetch() {
  code=0
  PATH="${2:-$work/bin:$PATH}" "$root/scripts/fetch-pinned.sh" "$1" "$work/file" https://one.test/x https://two.test/x \
    >"$work/out" 2>&1 || code=$?
}
sites one.test "$work/other.tar.xz" two.test "$work/good.tar.xz"
fetch "$ZIG_SHA256"
[ "$code" = 0 ] || fail "the first source has wrong bytes: exit $code"
cmp -s "$work/file" "$work/good.tar.xz" || fail "the first source has wrong bytes: not the file of the second one"

sites any "$work/good.tar.xz"
fetch ""
[ "$code" = 2 ] || fail "an empty checksum: exit $code"
[ ! -s "$CALLS" ] || fail "an empty checksum: a download started"

# A PATH with the programs that the script needs, but without sha256sum.
mkdir "$work/few"
for tool in bash cp cut mv rm; do
  ln -s "$(command -v "$tool")" "$work/few/$tool"
done
ln -s "$work/bin/curl" "$work/few/curl"
sites any "$work/good.tar.xz"
fetch "$ZIG_SHA256" "$work/few"
[ "$code" = 1 ] || fail "no sha256sum: exit $code"
[ ! -s "$CALLS" ] || fail "no sha256sum: a download started: $(cat "$work/out")"

[ "$failures" -eq 0 ] || exit 1
echo "test_fetch_pinned: PASS"
