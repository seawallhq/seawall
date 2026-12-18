#!/usr/bin/env bash
# Checks the parser of the helper's os_release fact against fixture files. It runs a copy of
# helper/seawall-helper whose os_release_file points at a fixture in a temporary folder, and
# removes the folder at the end. It reads no file of the machine it runs on.
#
# The Debian 13 and Ubuntu 24.04 fixtures are verbatim copies of /etc/os-release of the
# debian:trixie and ubuntu:24.04 images, with one comment line and one blank line added.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
helper="$root/helper/seawall-helper"

fail() { echo "test_helper_os_release: FAIL $*"; exit 1; }

grep -qx 'os_release_file=/etc/os-release' "$helper" ||
  fail "the helper has no line os_release_file=/etc/os-release"

scratch="$(mktemp -d "${TMPDIR:-/tmp}/test_helper_os_release.XXXXXX")" || exit 2
trap 'rm -rf "$scratch"' EXIT
sed "s|^os_release_file=/etc/os-release$|os_release_file=$scratch/os-release|" "$helper" \
  >"$scratch/seawall-helper" || fail "cannot copy the helper"
grep -qxF "os_release_file=$scratch/os-release" "$scratch/seawall-helper" ||
  fail "the copy has no line os_release_file=$scratch/os-release: TMPDIR holds a character that sed reads"

cases=0

# run: runs the copy on the fixture $scratch/os-release, with stdout and stderr in files.
run() {
  cases=$((cases + 1))
  sh "$scratch/seawall-helper" inspect os_release >"$scratch/out" 2>"$scratch/err" </dev/null
}

# reads <name> <expected value>: the fixture gives exit 0, the value and no stderr.
reads() {
  local rc
  run
  rc=$?
  [ "$rc" -eq 0 ] || fail "$1: exit $rc, $(cat "$scratch/err")"
  [ "$(cat "$scratch/out")" = "$2" ] || fail "$1: printed '$(cat "$scratch/out")', expected '$2'"
  [ ! -s "$scratch/err" ] || fail "$1: printed on stderr: $(cat "$scratch/err")"
}

# cannot <name>: the fixture gives exit 1, one line on stderr and nothing on stdout.
cannot() {
  local rc count
  run
  rc=$?
  count="$(wc -l <"$scratch/err" | tr -d ' ')"
  [ "$rc" -eq 1 ] || fail "$1: exit $rc, expected 1"
  [ ! -s "$scratch/out" ] || fail "$1: printed on stdout: $(cat "$scratch/out")"
  [ "$count" = 1 ] || fail "$1: $count lines on stderr, expected 1"
}

fixture() { cat >"$scratch/os-release"; }

fixture <<'EOF'
# A comment line, added by this test.
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"

VERSION_CODENAME=trixie
DEBIAN_VERSION_FULL=13.8
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
EOF
reads "Debian 13" "debian 13"

fixture <<'EOF'
# A comment line, added by this test.
PRETTY_NAME="Ubuntu 24.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.5 LTS (Noble Numbat)"

VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=noble
LOGO=ubuntu-logo
EOF
reads "Ubuntu 24.04" "ubuntu 24.04"

fixture <<'EOF'
ID_LIKE=debian
ID=ubuntu
VERSION_ID="24.04"
EOF
reads "ID_LIKE before ID" "ubuntu 24.04"

fixture <<'EOF'
ID=debian
VERSION_ID=13
EOF
reads "unquoted values" "debian 13"

fixture <<'EOF'
ID='debian'
VERSION_ID='13'
EOF
reads "single quotes" "debian 13"

rm -f "$scratch/os-release"
cannot "a missing file"

fixture <<'EOF'
PRETTY_NAME="Debian GNU/Linux forky/sid"
ID=debian
EOF
cannot "no VERSION_ID"

fixture <<'EOF'
ID=debian
ID=ubuntu
VERSION_ID=13
EOF
cannot "a repeated ID"

fixture <<'EOF'
ID=Debian
VERSION_ID=13
EOF
cannot "an upper-case value"

fixture <<'EOF'
ID="debian linux"
VERSION_ID=13
EOF
cannot "a value with a blank"

echo "test_helper_os_release: PASS $cases cases"
