#!/usr/bin/env bash
# Tests distributions_of of range/up.sh, which reads the list of --distribution, and in_start, which chooses the
# machines of a start. It takes the functions out of the script and runs them with sh, so it starts no virtual
# machine. Then it runs the whole script
# with a bad list, with a wrong word next to --planted and with an unknown name for --machine, which must end with the usage before the checks of the
# host, and with a misspelled key of an image, which must end before the list is read.
#
# It also runs the loop of .github/workflows/copies.yml that leaves only the default machines, on a copy of range/.
#
# It also runs --fetch as the whole script, with stand-ins for the tools of the host, on a copy of range/ and helper/.
#
# check.sh runs this test when one of these changes: range/ helper/
set -uo pipefail

# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
work="$(mktemp -d "${TMPDIR:-/tmp}/range-distributions.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_range_distributions: FAIL $1"
  sed 's/^/  /' "$work/err"
  failures=$((failures + 1))
}

sed -n '/^distributions_of() {$/,/^}$/p' "$root/range/up.sh" >"$work/distributions_of.sh"
if [ "$(tail -n 1 "$work/distributions_of.sh")" != '}' ]; then
  echo "test_range_distributions: FAIL range/up.sh has no function distributions_of"
  exit 1
fi
known='debian 13
debian 13
ubuntu 24.04
debian 12
ubuntu 22.04'

# read_list <list>: the distributions of the list, with the message in the file err.
read_list() {
  # shellcheck disable=SC2016
  sh -euc '. "$1"; distributions_of "$2" "$3"' sh "$work/distributions_of.sh" "$1" "$known" 2>"$work/err"
}

# takes <list> <want>: the function prints the lines of <want> and nothing on standard error.
takes() {
  local got
  got="$(read_list "$1")" || fail "'$1' was refused"
  [ "$got" = "$2" ] || fail "'$1' gave '$got', not '$2'"
  [ ! -s "$work/err" ] || fail "'$1' gave a message"
}

# refuses <list> <message>: the function fails with this one line.
refuses() {
  if read_list "$1" >/dev/null; then
    fail "'$1' was taken"
  fi
  [ "$(cat "$work/err")" = "up.sh: $2" ] || fail "'$1': the message is not: $2"
}

takes debian-13 'debian 13'
takes debian-12,ubuntu-22.04 'debian 12
ubuntu 22.04'
refuses '' "not a distribution: ''"
refuses , "not a distribution: ''"
refuses debian-12, "not a distribution: ''"
refuses ,debian-12 "not a distribution: ''"
refuses debian-12,,ubuntu-22.04 "not a distribution: ''"
refuses 'debian 12' "not a distribution: 'debian 12'"
refuses 'debian-12, ubuntu-22.04' "not a distribution: ' ubuntu-22.04'"
refuses 'debian-1*' "not a distribution: 'debian-1*'"
refuses debian "no machine has the distribution debian"
refuses debian-12,ubuntu-26.04 "no machine has the distribution ubuntu-26.04"
refuses debian-1 "no machine has the distribution debian-1"
refuses debian-12,ubuntu-22.04,debian-12 "the distribution debian-12 is given twice"

# in_start: the machines of machines.toml that a start has.
sed -n '/^in_start() {$/,/^}$/p' "$root/range/up.sh" >"$work/in_start.sh"
[ "$(tail -n 1 "$work/in_start.sh")" = '}' ] || fail "range/up.sh has no function in_start"
machines="$(sed -n -e 's/^name = "\(.*\)"$/\1/p' -e 's/^distribution = "\(.*\)"$/\1/p' -e 's/^role = "\(.*\)"$/\1/p' \
  "$root/range/machines.toml" | paste -d '|' - - -)"
# starts <planted> <distributions> <want>: the names of the machines, with a space between them.
starts() {
  local got
  # shellcheck disable=SC2016
  got="$(printf '%s\n' "$machines" | sh -euc '. "$1"; planted=$2; want_dists=$3; some=$3; drift=""
    while IFS="|" read -r name distribution role; do
      if in_start "$distribution" "$role"; then echo "$name"; fi
    done' sh "$work/in_start.sh" "$1" "$2" 2>"$work/err" | paste -s -d ' ' -)"
  [ "$got" = "$3" ] || fail "a start with planted='$1' of '$2' has '$got', not '$3'"
}
starts yes '' 'debian-planted ubuntu-planted debian12-planted ubuntu2204-planted'
starts yes 'debian 12
ubuntu 22.04' 'debian12-planted ubuntu2204-planted'

# A wrong word next to --planted, and a form that --fetch does not go with.
for words in '--distribution debian-13 --plant' '--planted --distribution' '--distribution debian-13 --planted x' \
  '--fetch --fetch' '--fetch --drift' '--fetch --machine debian-default' '--fetch --planted x' '--planted --fetch'; do
  rc=0
  # shellcheck disable=SC2086
  SEAWALL_RANGE_DIR="$work" sh "$root/range/up.sh" $words >"$work/out" 2>"$work/err" || rc=$?
  [ "$rc" -eq 2 ] || fail "up.sh $words: exit $rc, not 2"
done

# The whole script: exit 2 with the usage, and nothing is made in the range folder.
for list in '' debian-14 debian-12,debian-12; do
  rc=0
  SEAWALL_RANGE_DIR="$work" SEAWALL_RANGE_MACHINES="$root/range/machines.toml" \
    sh "$root/range/up.sh" --distribution "$list" >"$work/out" 2>"$work/err" || rc=$?
  [ "$rc" -eq 2 ] || fail "up.sh --distribution '$list': exit $rc, not 2"
  grep -q '^usage: up.sh ' "$work/err" || fail "up.sh --distribution '$list': no usage"
  [ ! -e "$work/run" ] || fail "up.sh --distribution '$list' made run/"
done

# An unknown machine.
rc=0
SEAWALL_RANGE_DIR="$work" SEAWALL_RANGE_MACHINES="$root/range/machines.toml" \
  sh "$root/range/up.sh" --machine debian-defaults >"$work/out" 2>"$work/err" || rc=$?
[ "$rc" -eq 2 ] || fail "up.sh --machine with an unknown name: exit $rc, not 2"
grep -q '^usage: up.sh ' "$work/err" || fail "up.sh --machine with an unknown name: no usage"
grep -q '^up.sh: .* has no machine debian-defaults$' "$work/err" ||
  fail "up.sh --machine with an unknown name: the message does not name it"

# A misspelled key of an image. The list is a bad one, so that no version of up.sh starts a machine here.
sed 's/^codename = "noble"$/codenam = "noble"/' "$root/range/machines.toml" >"$work/machines.toml"
rc=0
SEAWALL_RANGE_DIR="$work" SEAWALL_RANGE_MACHINES="$work/machines.toml" \
  sh "$root/range/up.sh" --distribution debian-14 >"$work/out" 2>"$work/err" || rc=$?
[ "$rc" -eq 1 ] || fail "a misspelled key of an image: exit $rc, not 1"
[ "$(cat "$work/err")" = "up.sh: $work/machines.toml: [image.ubuntu] has the unknown key codenam" ] ||
  fail "a misspelled key of an image: the message does not name the image and the key"

# --fetch, as the whole script with stand-ins for the tools of the host. The copy of the script takes a file of the test
# for /dev/kvm, and the copy of the machines file has the checksum of what the stand-in curl writes. The name of the
# range folder is short, because up.sh puts Unix sockets in it.
mkdir -p "$work/host/bin" "$work/host/range" "$work/d"
cp -R "$root/helper" "$work/host/helper"
cp "$root"/range/*.sh "$root"/range/*.toml "$work/host/range/"
: >"$work/host/kvm"
sed "s|/dev/kvm|$work/host/kvm|g" "$root/range/up.sh" >"$work/host/range/up.sh"
echo "an image" >"$work/host/image"
if command -v sha256sum >/dev/null 2>&1; then
  image_sum="$(sha256sum "$work/host/image" | cut -d ' ' -f 1)"
else
  image_sum="$(shasum -a 256 "$work/host/image" | cut -d ' ' -f 1)"
  printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' >"$work/host/bin/sha256sum"
fi
sed "s/^sha256 = .*/sha256 = \"$image_sum\"/" "$root/range/machines.toml" >"$work/host/range/machines.toml"
# shellcheck disable=SC2016 # The variables are those of the stand-ins.
for tool in qemu-system-x86_64 qemu-img mkfs.vfat mcopy ss setsid cargo ssh ssh-keygen; do
  printf '#!/bin/sh\necho "%s $*" >>"$STUB_CALLS"\nexit 1\n' "$tool" >"$work/host/bin/$tool"
done
printf '#!/bin/sh\nshift\nexec "$@"\n' >"$work/host/bin/timeout"
cat >"$work/host/bin/curl" <<'EOF'
#!/bin/sh
echo "curl $*" >>"$STUB_CALLS"
[ -z "${STUB_CURL_FAILS:-}" ] || exit 22
while [ "$#" -gt 1 ]; do
  [ "$1" != -o ] || cp "$STUB_IMAGE" "$2"
  shift
done
EOF
chmod +x "$work/host/bin"/*
# fetches <want exit> <want downloads> [<env assignment> ...]: up.sh --fetch for the planted machine of Debian 13.
fetches() {
  local want_rc=$1 want=$2 rc=0 got
  shift 2
  : >"$work/host/calls"
  env PATH="$work/host/bin:$PATH" STUB_CALLS="$work/host/calls" STUB_IMAGE="$work/host/image" \
    SEAWALL_RANGE_DIR="$work/d" SEAWALL_RANGE_MACHINES="$work/host/range/machines.toml" \
    SEAWALL_RANGE_OVMF_CODE="$work/host/image" SEAWALL_RANGE_OVMF_VARS="$work/host/image" SEAWALL_RANGE_HELPER= "$@" \
    sh "$work/host/range/up.sh" --fetch --distribution debian-13 --planted >"$work/out" 2>"$work/err" || rc=$?
  [ "$rc" -eq "$want_rc" ] || fail "up.sh --fetch $*: exit $rc, not $want_rc: $(cat "$work/err")"
  # The question for the device loader is the only other call.
  got="$(grep -v '^qemu-system-x86_64 -device help$' "$work/host/calls" | sed 's/^curl .* //' | tr '\n' ' ')"
  [ "$got" = "$want" ] || fail "up.sh --fetch $*: the calls are '$got', not '$want'"
  got="$(cd "$work/d" && find . -type f -o -name 'run*' | sort | tr '\n' ' ')"
  [ "$got" = "${image_there:-}" ] || fail "up.sh --fetch $*: the range folder has '$got', not '${image_there:-}'"
}
image_url="$(sed -n '/^\[image.debian\]$/,/^sha256/s/^url = "\(.*\)"$/\1/p' "$root/range/machines.toml")"
image_there=""
fetches 1 "$image_url " STUB_CURL_FAILS=1
image_there="./images/debian-$(printf %.12s "$image_sum").qcow2 "
fetches 0 "$image_url "
cmp -s "$work/host/image" "$work/d/${image_there% }" || fail "up.sh --fetch wrote another image"
# The image is there and is only checked.
fetches 0 ""
# A prepared disk has only what differs from the image, so its start needs the image too, and nothing else of the setup.
fetches 0 "" SEAWALL_RANGE_PREPARED=true
image_file="$work/d/${image_there% }"
rm "$image_file"
fetches 0 "$image_url " SEAWALL_RANGE_PREPARED=require

# The jobs shelf of copies.yml: the loop leaves the machines that the jobs name, and range/up.sh takes the two files.
# The unknown name for --machine ends the script after its comparison of the files, before the checks of the host.
workflow="$root/.github/workflows/copies.yml"
mkdir -p "$work/tree/range"
cp "$root/range/up.sh" "$root/range/machines.toml" "$root/range/scope.toml" "$root/range/plants.toml" "$work/tree/range/"
sed -n '/^          for file in range\/machines.toml /,/^          done$/p' "$workflow" >"$work/loop.sh"
: >"$work/err"
[ -s "$work/loop.sh" ] || fail "copies.yml has no loop over the files of the range"
(cd "$work/tree" && bash -euo pipefail "$work/loop.sh") 2>"$work/err" || fail "the loop of copies.yml failed"
want="$(sed -n 's/^            machines: //p' "$workflow" | tr ' ' '\n' | sort)"
got="$(sed -n 's/^name = "\(.*\)"$/\1/p' "$work/tree/range/machines.toml" | sort)"
[ "$got" = "$want" ] || fail "the loop of copies.yml leaves other machines than the jobs name: $got"
rc=0
SEAWALL_RANGE_DIR="$work" SEAWALL_RANGE_MACHINES="$work/tree/range/machines.toml" \
  sh "$work/tree/range/up.sh" --machine debian-planted >"$work/out" 2>"$work/err" || rc=$?
[ "$rc" -eq 2 ] || fail "up.sh with the files of the loop: exit $rc, not 2"

[ "$failures" -eq 0 ] || exit 1
echo "test_range_distributions: PASS"
