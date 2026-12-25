#!/usr/bin/env bash
# Tests range/package-lists.sh, which gets the apt package lists of the range machines, with a stub curl that
# serves a small tree and a stub date. Then it tests the functions of range/up.sh that call it and that copy
# the lists to a seed, with a stub mcopy. It needs no network and starts no virtual machine.
#
# check.sh runs this test when one of these changes: range/package-lists.sh range/up.sh
# shellcheck disable=SC2016
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-lists.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_package_lists: FAIL $1"
  failures=$((failures + 1))
}

script="$root/range/package-lists.sh"
snapshot=20260102T030405Z

# The stub curl serves $TREE/<URL without http://>, answers 404 for a missing file, logs its call and adds
# STUB_COST seconds to the clock that the stub date reads.
mkdir "$work/bin"
cat >"$work/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CALLS"
echo "$(($(cat "$CLOCK") + ${STUB_COST:-0}))" >"$CLOCK"
out=
while [ "$#" -gt 1 ]; do
  [ "$1" != -o ] || out=$2
  shift
done
[ -f "$TREE/${1#http://}" ] || exit 22
cat "$TREE/${1#http://}" >"$out" || exit 23
EOF
cat >"$work/bin/date" <<'EOF'
#!/bin/sh
cat "$CLOCK"
EOF
chmod +x "$work/bin/curl" "$work/bin/date"
export TREE CALLS="$work/calls" CLOCK="$work/clock"

# hash <file>
hash() { sha256sum "$1" | cut -d' ' -f1; }
# publish <archive> <InRelease archive> <suite> <component>...: a list of each component in the archive and in
# the snapshot, and the InRelease of the suite in the snapshot.
publish() {
  local live=$1 dated=$2 suite=$3 component sum sums=""
  shift 3
  for component in "$@"; do
    echo "the packages of $dated $suite $component" >"$work/list"
    sum="$(hash "$work/list")"
    for archive in "$live" "$dated"; do
      mkdir -p "$TREE/$archive/dists/$suite/$component/binary-amd64/by-hash/SHA256"
      cp "$work/list" "$TREE/$archive/dists/$suite/$component/binary-amd64/by-hash/SHA256/$sum"
    done
    sums="$sums $sum 11 $component/binary-amd64/Packages.xz"$'\n'
  done
  {
    printf '%s\n' '-----BEGIN PGP SIGNED MESSAGE-----' 'Hash: SHA512' '' "Suite: $suite" 'MD5Sum:' \
      " 0123456789abcdef0123456789abcdef 11 main/binary-amd64/Packages.xz" 'SHA256:'
    printf '%s' "$sums"
    printf '%s\n' '-----BEGIN PGP SIGNATURE-----' 'x' '-----END PGP SIGNATURE-----'
  } >"$TREE/$dated/dists/$suite/InRelease"
}
ubuntu=archive.ubuntu.com/ubuntu
ubuntu_dated=snapshot.ubuntu.com/ubuntu/$snapshot
debian=deb.debian.org/debian
debian_dated=snapshot.debian.org/archive/debian/$snapshot
debian_security=security.debian.org/debian-security
debian_security_dated=snapshot.debian.org/archive/debian-security/$snapshot

# new <name>: a fresh tree, clock and folder.
new() {
  case_name=$1
  TREE="$work/tree"
  rm -rf "$TREE" "$work/lists"
  folder="$work/lists/a folder"
  echo 1000 >"$CLOCK"
  STUB_COST=0
  for suite in noble noble-updates noble-security; do
    publish "$ubuntu" "$ubuntu_dated" "$suite" main universe
  done
  publish "$debian" "$debian_dated" trixie main
  publish "$debian_security" "$debian_security_dated" trixie-security main
}
# lists <id> <codename> <want lists> <want kept> [<deadline>]: runs the script and checks its last line.
lists() {
  local rc=0 all=6 want
  [ "$1" = ubuntu ] || all=2
  : >"$CALLS"
  PATH="$work/bin:$PATH" STUB_COST=$STUB_COST sh "$script" "$1" "$2" "$snapshot" "$folder" "${5:-1300}" \
    >"$work/out" 2>&1 || rc=$?
  [ "$rc" = 0 ] || fail "$case_name: exit $rc"
  want="package-lists.sh: $1 $2: $3 of $all lists, $4 kept, "
  case "$(tail -n 1 "$work/out")" in
    "$want"*' seconds') ;;
    *) fail "$case_name: the last line is '$(tail -n 1 "$work/out")', not '$want...'" ;;
  esac
  ! grep -qvE '^-fsSL --connect-timeout 10 --max-time [0-9]+ -o ' "$CALLS" || fail "$case_name: a curl call without its options"
  [ -z "$(find "$work/lists" -name '*.part' 2>/dev/null)" ] || fail "$case_name: a .part file is left"
}
# urls: the URLs of the last run, one on each line, with each hash as HASH.
urls() { sed -E 's/.* http:/http:/; s/[0-9a-f]{64}$/HASH/' "$CALLS"; }
# want_urls <line>...
want_urls() { [ "$(urls)" = "$(printf '%s\n' "$@")" ] || fail "$case_name: the URLs are $(urls)"; }
# count <pattern>: the number of files in the folder with that path.
count() { find "$folder" -type f -path "$1" 2>/dev/null | wc -l | tr -d ' '; }
by=binary-amd64/by-hash/SHA256
release() { echo "http://$ubuntu_dated/dists/$1/InRelease"; }

new "an empty folder, ubuntu"
lists ubuntu noble 6 0
want_urls "$(release noble)" "http://$ubuntu/dists/noble/main/$by/HASH" "http://$ubuntu/dists/noble/universe/$by/HASH" \
  "$(release noble-updates)" "http://$ubuntu/dists/noble-updates/main/$by/HASH" \
  "http://$ubuntu/dists/noble-updates/universe/$by/HASH" \
  "$(release noble-security)" "http://$ubuntu/dists/noble-security/main/$by/HASH" \
  "http://$ubuntu/dists/noble-security/universe/$by/HASH"
[ "$(count '*/main/dists/*/by-hash/SHA256/*')" = 6 ] || fail "$case_name: not 6 lists"
for suite in noble noble-updates noble-security; do
  cmp -s "$folder/main/dists/$suite/InRelease" "$TREE/$ubuntu_dated/dists/$suite/InRelease" ||
    fail "$case_name: the InRelease of $suite differs"
done
case_name="a second run"
lists ubuntu noble 6 6
[ ! -s "$CALLS" ] || fail "$case_name: a download started"
case_name="a second run with one wrong list"
echo x >>"$(find "$folder/main/dists/noble-updates/main" -type f)"
lists ubuntu noble 6 5
want_urls "$(release noble-updates)" "http://$ubuntu/dists/noble-updates/main/$by/HASH"
case_name="a second run, and no archive answers"
rm -rf "$TREE"
lists ubuntu noble 6 6
[ ! -s "$CALLS" ] || fail "$case_name: a download started"

new "an empty folder, debian"
lists debian trixie 2 0
want_urls "http://$debian_dated/dists/trixie/InRelease" "http://$debian/dists/trixie/main/$by/HASH" \
  "http://$debian_security_dated/dists/trixie-security/InRelease" \
  "http://$debian_security/dists/trixie-security/main/$by/HASH"
[ "$(count '*/security/dists/trixie-security/main/*')" = 1 ] || fail "$case_name: no list of the security archive"

# The normal archive lacks a list, or has other bytes under its name.
new "a normal archive without the lists"
rm -rf "${TREE:?}/$ubuntu"
lists ubuntu noble 6 0
[ "$(urls | grep -cF "http://$ubuntu_dated/dists/noble/universe/$by/HASH")" = 1 ] || fail "$case_name: the snapshot was not asked"
new "a normal archive with wrong bytes"
find "$TREE/$ubuntu" -type f -exec sh -c 'echo wrong >"$1"' sh {} \;
lists ubuntu noble 6 0
! grep -rqx wrong "$folder" || fail "$case_name: wrong bytes are kept"

new "a kept list with other bytes, and a .part file that is left"
lists ubuntu noble 6 0
kept="$(find "$folder/main/dists/noble/universe" -type f)"
echo x >>"$kept"
echo cut >"$folder/main/dists/noble/InRelease.part"
lists ubuntu noble 6 5
[ "$(hash "$kept")" = "${kept##*/}" ] || fail "$case_name: the wrong list stays"

new "no archive answers"
rm -rf "$TREE"
lists ubuntu noble 0 0
[ "$(count '*')" = 0 ] || fail "$case_name: a file is there"

# An InRelease that does not arrive whole leaves the old copy and its lists. A wrong list makes the script ask
# for the InRelease.
damage() { echo x >>"$(find "$folder/main/dists/trixie/main" -type f)"; }
new "an InRelease that fails"
lists debian trixie 2 0
published="$TREE/$debian_dated/dists/trixie/InRelease"
cp "$published" "$work/InRelease"
rm "$published"
damage
lists debian trixie 2 1
[ "$(urls | head -n 1)" = "http://$debian_dated/dists/trixie/InRelease" ] || fail "$case_name: it was not asked for"
cmp -s "$folder/main/dists/trixie/InRelease" "$work/InRelease" || fail "$case_name: the old copy is gone"
for body in html cut no-sums; do
  case "$body" in
    html) echo '<html>SHA256:</html>' ;;
    cut) sed '$d' "$work/InRelease" ;;
    no-sums) grep -vx 'SHA256:' "$work/InRelease" ;;
  esac >"$published"
  case_name="an InRelease with another body, $body"
  damage
  lists debian trixie 2 1
  [ "$(urls | head -n 1)" = "http://$debian_dated/dists/trixie/InRelease" ] || fail "$case_name: it was not asked for"
  cmp -s "$folder/main/dists/trixie/InRelease" "$work/InRelease" || fail "$case_name: the old copy is gone"
done
# A kept InRelease that is damaged heals at the next run.
cp "$work/InRelease" "$published"
echo damaged >"$folder/main/dists/trixie/InRelease"
case_name="a damaged InRelease"
lists debian trixie 2 2
cmp -s "$folder/main/dists/trixie/InRelease" "$work/InRelease" || fail "$case_name: it stays"

# The time limit.
new "a deadline that is over"
lists ubuntu noble 0 0 1000
[ ! -s "$CALLS" ] || fail "$case_name: a download started"
# limits <want>: the time limit of each download of the last run.
limits() {
  local got
  got="$(sed 's/.*--max-time \([0-9]*\) .*/\1/' "$CALLS" | tr '\n' ' ')"
  [ "$got" = "$1" ] || fail "$case_name: the limits are $got"
}
new "a slow archive"
STUB_COST=100
lists ubuntu noble 2 0
limits "30 120 100 "
new "little time"
lists debian trixie 2 0 1010
limits "10 10 10 10 "

new "a folder that cannot be made"
mkdir "$work/lists"
echo file >"$work/lists/a folder"
lists ubuntu noble 0 0
[ "$(cat "$folder")" = file ] || fail "$case_name: the file changed"

# wrong <argument>...: the usage and exit 2.
wrong() {
  local rc=0
  PATH="$work/bin:$PATH" sh "$script" "$@" >"$work/out" 2>&1 || rc=$?
  [ "$rc" = 2 ] || fail "the arguments '$*': exit $rc"
  grep -q '^usage: package-lists.sh ' "$work/out" || fail "the arguments '$*': no usage"
}
: >"$CALLS"
wrong
wrong fedora x "$snapshot" "$work/x" 1300
wrong debian ../x "$snapshot" "$work/x" 1300
wrong debian trixie 2026 "$work/x" 1300
wrong debian trixie "$snapshot" '' 1300
wrong debian trixie "$snapshot" "$work/x" soon
wrong debian trixie "$snapshot" "$work/x" 1300 more
[ ! -s "$CALLS" ] || fail "wrong arguments: a download started"

# The functions of range/up.sh.
up="$root/range/up.sh"
echo 'set -eu' >"$work/functions.sh"
# take <function>...: the functions of range/up.sh, in functions.sh.
take() {
  local name
  for name in "$@"; do
    sed -n "/^$name() {\$/,/^}\$/p" "$root/range/up.sh" >"$work/one.sh"
    if [ "$(tail -n 1 "$work/one.sh")" != '}' ]; then
      echo "test_range_package_lists: FAIL range/up.sh has no function $name"
      exit 1
    fi
    cat "$work/one.sh" >>"$work/functions.sh"
  done
}
take get_optional get lists_name get_lists copy_lists

# get_lists: one call for each folder, and the exit code of a call does not end the start. The first of two
# calls gets half of the 300 seconds, and the last one gets the rest.
echo 1000 >"$CLOCK"
cat >"$work/package-lists" <<'EOF'
#!/bin/sh
echo "$*" >>"$CALLS"
echo 1100 >"$CLOCK"
exit "$STUB_EXIT"
EOF
chmod +x "$work/package-lists"
conf='image.one apt_snapshot 20260102T030405Z
image.one codename trixie
image.two apt_snapshot 20260102T030405Z
image.two codename bookworm
image.three apt_snapshot 20260102T030405Z
machine.1 image one
machine.1 distribution debian 13
machine.2 image one
machine.2 distribution debian 13
machine.3 image two
machine.3 distribution debian 12
machine.4 image three
machine.4 distribution ubuntu 22.04'
for code in 0 1; do
  : >"$CALLS"
  echo 1000 >"$CLOCK"
  got="$(PATH="$work/bin:$PATH" STUB_EXIT=$code conf="$conf" machines=" machine.1 machine.2 machine.3 machine.4" \
    dir=/r package_lists="$work/package-lists" machines_file=m \
    sh -c '. "$1"; get_lists; echo end' sh "$work/functions.sh" 2>/dev/null)" || fail "get_lists, exit $code: it failed"
  [ "$got" = end ] || fail "get_lists, exit $code: it printed '$got'"
  [ "$(cat "$CALLS")" = "debian trixie $snapshot /r/package-lists/debian-trixie-$snapshot 1150
debian bookworm $snapshot /r/package-lists/debian-bookworm-$snapshot 1300" ] || fail "get_lists: the calls are $(cat "$CALLS")"
done

# copy_lists: a mcopy that fails is one line. The lists go on the seed after the files that the machine needs.
printf '#!/bin/sh\necho "$*" >>"$CALLS"\nexit "$STUB_EXIT"\n' >"$work/bin/mcopy"
chmod +x "$work/bin/mcopy"
for code in 0 1; do
  : >"$CALLS"
  got="$(PATH="$work/bin:$PATH" STUB_EXIT=$code sh -c '. "$1"; copy_lists seed.img /r/lists; echo end' sh "$work/functions.sh" 2>"$work/err")" ||
    fail "copy_lists, exit $code: it failed"
  [ "$got" = end ] || fail "copy_lists, exit $code: it printed '$got'"
  [ "$(wc -l <"$work/err" | tr -d ' ')" = "$code" ] || fail "copy_lists, exit $code: $(cat "$work/err")"
  [ "$(cat "$CALLS")" = "-s -i seed.img /r/lists ::lists" ] || fail "copy_lists: the call is $(cat "$CALLS")"
done
order="$(sed -n '/^start_machine() {$/,/^}$/p' "$up" | grep -oE '::(seawall-helper|plants\.sh)|copy_lists' | tr '\n' ' ')"
[ "$order" = '::seawall-helper ::plants.sh copy_lists ' ] || fail "start_machine fills the seed in the order '$order'"

[ "$failures" -eq 0 ] || exit 1
echo "test_range_package_lists: PASS"
