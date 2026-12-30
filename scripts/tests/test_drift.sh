#!/usr/bin/env bash
# Tests the weekly drift job: how range/up.sh --drift reads the drift tables, picks the machines and gets the images,
# the issue of scripts/drift.sh, and the file .github/workflows/drift.yml. It takes the functions out of up.sh and
# runs them with sh and a stub curl, so it uses no network and starts no virtual machine. A stub gh stands in for
# GitHub. scripts/tests/test_advisory_feeds.sh tests the rest of scripts/lib/issue.sh.
#
# check.sh runs this test when one of these changes: scripts/drift.sh range/up.sh range/machines.toml range/scope.toml range/plants.toml
# shellcheck disable=SC2016
set -uo pipefail

while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep -E '^(GIT_|GITHUB_|GH_)')

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
up="$root/range/up.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/drift-test.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "test_drift: FAIL $1"
  failures=$((failures + 1))
}
# same <name> <got> <want>
same() { [ "$2" = "$3" ] || fail "$1: got '$2', not '$3'"; }

# The parts of up.sh: the functions, the reader of the machines file, the choice of the machines, and the two places
# that put the drift images in and get them.
for name in die get_optional get check small_file published_sum build_id pin_drift image_file lists_name \
  download_image fetch_image get_image in_start; do
  sed -n "/^$name() {\$/,/^}\$/p" "$up" >"$work/one.sh"
  [ "$(tail -n 1 "$work/one.sh")" = '}' ] || { fail "range/up.sh has no function $name"; exit 1; }
  cat "$work/one.sh" >>"$work/functions.sh"
done
sed -n "/^conf=\\\$(awk '\$/,/^' \"\\\$machines_file\")/p" "$up" >"$work/read.sh"
sed -n '/^machines=""$/,/^esac$/p' "$up" >"$work/choose.sh"
sed -n '/^sum_form=/,/^done$/p' "$up" >"$work/pin.sh"
sed -n '/^  mkdir -p "\$dir\/images"$/,/^  done$/p' "$up" >"$work/images.sh"
for part in read choose pin images; do
  [ -s "$work/$part.sh" ] || { fail "range/up.sh has no part $part"; exit 1; }
done

# The stub curl answers with the file web/<name of the URL>.<number of the call for that name>, or else with
# web/<name>, and fails without one. It logs its arguments.
mkdir "$work/bin"
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$CASE/calls"
url="${!#}"
name="${url##*/}"
out=/dev/stdout
while [ "$#" -gt 1 ]; do
  [ "$1" != -o ] || out="$2"
  shift
done
n="$(grep -c "/$name\$" "$CASE/calls")"
file="$CASE/web/$name.$n"
[ -e "$file" ] || file="$CASE/web/$name"
[ -s "$file" ] || exit 22
cat "$file" >"$out"
EOF

# start <name> <image>: runs the two parts of up.sh for one image, then prints what the later steps read from conf.
# The output is in $CASE/out, the exit code in rc.
start() {
  rc=0
  PATH="$work/bin:$PATH" sh -c '
    set -eu
    work=$1 dir=$2 images=$3 machines_file=$4 drift=yes
    . "$work/functions.sh"
    . "$work/read.sh"
    . "$work/pin.sh"
    . "$work/images.sh"
    m=$(printf "%s\n" "$conf" | awk -v i="$images" "\$2 == \"image\" && \$3 == i { print \$1; exit }")
    echo "snapshot [$(get "image.$images" apt_snapshot)] lists [$(lists_name "$m")]"
    echo "file $(image_file "$images")"
  ' sh "$work" "$CASE/range" "$1" "$root/range/machines.toml" >"$CASE/out" 2>&1 || rc=$?
}
# new_case <name>
new_case() {
  export CASE="$work/$1"
  mkdir -p "$CASE/web"
}
# downloads <name>: the calls of curl for the file with that name.
downloads() { grep -c "/$1\$" "$CASE/calls"; }
has() { grep -qxF -- "$2" "$CASE/out" || fail "$1: no line '$2': $(cat "$CASE/out")"; }

chmod +x "$work/bin/curl"
export CASE="$work"
debian="debian-13-genericcloud-amd64-daily"
ubuntu=noble-server-cloudimg-amd64.img
echo "an image" >"$work/good"
echo "another image" >"$work/other"
good_512="$(sha512sum <"$work/good" | cut -d' ' -f1)"
other_512="$(sha512sum <"$work/other" | cut -d' ' -f1)"
good_256="$(sha256sum <"$work/good" | cut -d' ' -f1)"

# The line of the checksum file. sum_of <name> <want> <lines>: want is empty when no line counts.
sum_of() {
  same "checksum, $1" "$(printf '%s\n' "$3" | sh -c '. "$1"; published_sum a.img' sh "$work/functions.sh")" "$2"
}
sum_of "128 digits" "$good_512" "$good_512  a.img"
sum_of "64 digits and a *" "$good_256" "$good_256 *a.img"
sum_of "a longer name" "$good_256" "$other_512  my-a.img"$'\n'"$good_256  a.img"$'\n'"$other_512  a.img.zst"
sum_of "no line" "" "$good_256  b.img"
sum_of "two lines" "" "$good_256  a.img"$'\n'"$good_256 *a.img"
sum_of "a sum that is cut" "" "${good_256%?}  a.img"

# The image of Debian, whose checksum has 128 digits. The build file also has versions of packages.
debian_web() {
  cp "$work/good" "$CASE/web/$debian.qcow2"
  printf '%s  %s\n' "$other_512" "$debian.raw" "$good_512" "$debian.qcow2" >"$CASE/web/SHA512SUMS"
  printf '    "version": "20260102-11"\n    "version": "20250419+deb13u1"\n    "version": "20200101-1"\n' \
    >"$CASE/web/$debian.json"
}
new_case debian
debian_web
start debian
same "debian: exit code" "$rc" 0
has debian "up.sh: the drift image debian is build 20260102-11, checksum ${good_512:0:12}"
# The machines get no date of a snapshot and no package lists, and their disk is on the drift image.
has debian "snapshot [] lists []"
has debian "file $CASE/range/images/debian-${good_512:0:12}.qcow2"
cmp -s "$work/good" "$CASE/range/images/debian-${good_512:0:12}.qcow2" || fail "debian: not the image of the build"
same "debian: downloads over HTTPS only" "$(grep -c -- '--proto =https --proto-redir =https' "$CASE/calls")" 3
# A second start with the same build uses the file that is there.
start debian
same "a second start" "$rc $(downloads "$debian.qcow2")" "0 1"

# The image of Ubuntu, whose checksum has 64 digits.
new_case ubuntu
cp "$work/good" "$CASE/web/$ubuntu"
echo "$good_256 *$ubuntu" >"$CASE/web/SHA256SUMS"
echo serial=20260103 >"$CASE/web/build-info.txt"
start ubuntu
same "ubuntu: exit code" "$rc" 0
has ubuntu "up.sh: the drift image ubuntu is build 20260103, checksum ${good_256:0:12}"

# The folder moves to the next build after the first checksum file: the second try takes the new checksum and id.
new_case moved
debian_web
echo "$other_512  $debian.qcow2" >"$CASE/web/SHA512SUMS.1"
echo '    "version": "20260101-10"' >"$CASE/web/$debian.json.1"
start debian
same "a moved folder: exit code" "$rc" 0
same "a moved folder: the build" "$(grep -c 'is build' "$CASE/out")" 1
has "a moved folder" "up.sh: the drift image debian is build 20260102-11, checksum ${good_512:0:12}"

new_case never
debian_web
echo "$other_512  $debian.qcow2" >"$CASE/web/SHA512SUMS"
start debian
same "an image that never matches" "$rc $(downloads "$debian.qcow2") $(ls "$CASE/range/images")" "1 3 "

# Without a published checksum nothing goes on, on the first try and on a later one.
new_case no-sums
debian_web
rm "$CASE/web/SHA512SUMS"
start debian
same "no checksum file" "$rc $(downloads "$debian.qcow2")" "1 0"
has "no checksum file" "up.sh: the checksum file of drift.debian cannot be fetched"
new_case no-sums-later
debian_web
echo "$other_512  $debian.qcow2" >"$CASE/web/SHA512SUMS.1"
: >"$CASE/web/SHA512SUMS.2"
start debian
same "no checksum file on the second try" "$rc $(downloads "$debian.qcow2")" "1 1"

new_case no-image
debian_web
rm "$CASE/web/$debian.qcow2"
start debian
same "a failed image download" "$rc $(ls "$CASE/range/images")" "1 "

new_case no-build
debian_web
rm "$CASE/web/$debian.json"
start debian
same "no build file: exit code" "$rc" 0
has "no build file" "up.sh: the drift image debian is build unknown, checksum ${good_512:0:12}"

# The machines of --drift: the default ones.
got="$(sh -c '
  set -eu
  machines_file=$2 mode=all only="" some="" want_dists="" planted="" drift=yes
  . "$1/functions.sh"
  . "$1/read.sh"
  all_machines=$(printf "%s\n" "$conf" | awk "\$1 ~ /^machine\\./ && \$2 == \"name\" { print \$1 }")
  . "$1/choose.sh"
  for m in $machines; do get "$m" name; done
' sh "$work" "$root/range/machines.toml" | tr '\n' ' ')"
same "the machines" "$got" "debian-default ubuntu-default debian12-default ubuntu2204-default "

# The whole script, with a helper that does not exist, so that no version of it goes on to the images.
# refuses <name> <exit code> <message> <sed program> <argument>...
refuses() {
  local name="$1" want="$2" message="$3" program="$4" code=0
  shift 4
  sed "$program" "$root/range/machines.toml" >"$work/machines.toml"
  SEAWALL_RANGE_DIR="$work/none" SEAWALL_RANGE_MACHINES="$work/machines.toml" SEAWALL_RANGE_HELPER="$work/none" \
    sh "$up" "$@" >"$work/out" 2>&1 || code=$?
  same "$name: exit code" "$code" "$want"
  grep -qF -- "$message" "$work/out" || fail "$name: no '$message': $(cat "$work/out")"
}
refuses "a misspelled key" 1 "[drift.ubuntu] has the unknown key sum_url" \
  '/^\[drift.ubuntu\]$/,/^$/s/^sums_url/sum_url/' --machine debian-default
refuses "a drift table without its image" 1 "[drift.fedora] has no [image.fedora]" \
  's/^\[drift.ubuntu\]$/[drift.fedora]/' --machine debian-default
refuses "an image without a drift table" 1 "has no url in [drift.ubuntu]" '/^\[drift.ubuntu\]$/,/^$/d' --drift
refuses "a URL without TLS" 1 "sums_url of drift.debian is not valid" \
  '/^\[drift.debian\]$/,/^$/s/^sums_url = "https/sums_url = "http/' --drift
refuses "one argument too many" 2 "usage: up.sh" '' --drift "$work/none/run"

# The issue. The stub gh gives an empty list, and keeps the arguments and the body of the new issue.
cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
case "$2" in
  *\?state=open*) echo '[]' ;;
  *)
    echo "$4" >"$CASE/title"
    cp "${6#body=@}" "$CASE/body"
    echo '{"number":41}'
    ;;
esac
EOF
chmod +x "$work/bin/gh"
link="Run: https://github.com/o/r/actions/runs/77"
fence='```'
# issue <name>: runs drift.sh on the folder of the case.
issue() {
  same "$1: the result" "$(PATH="$work/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_SERVER_URL=https://github.com \
    GITHUB_RUN_ID=77 TMPDIR="$work" bash "$root/scripts/drift.sh" issue "$CASE" 2>&1)" "drift: OPENED #41"
}

new_case differences
cat >"$CASE/log" <<'EOF'
   Compiling checks v0.1.0
up.sh: the drift image debian is build 20260102-11, checksum 0123456789ab
  up.sh: indented
range-test: a line of the test
@name FAIL x: foreign
ok build
FAIL default-expected: debian-default: a: clean in x.toml, finding in the run; b: finding in x.toml, not in the run
ubuntu-default: a: clean in y.toml, finding in the run
range-test: FAIL default-expected
EOF
issue "two machines"
same "two machines: the title" "$(cat "$CASE/title")" "title=Distribution drift"
same "two machines: the text" "$(cat "$CASE/body")" "${fence}text
up.sh: the drift image debian is build 20260102-11, checksum 0123456789ab
debian-default: a: clean in x.toml, finding in the run
debian-default: b: finding in x.toml, not in the run
ubuntu-default: a: clean in y.toml, finding in the run
$fence

$link"

new_case failed-start
printf '%s\n' "up.sh: debian-default: the provision script failed in the step packages" \
  "FAIL default-expected: no gateway" >"$CASE/log"
issue "no machine named"
same "no machine named: the text" "$(cat "$CASE/body")" "${fence}text
up.sh: debian-default: the provision script failed in the step packages
FAIL default-expected: no gateway
$fence

$link"

new_case many
{
  printf 'FAIL default-expected: debian-default: '
  for n in $(seq 250); do printf 'check-%s: %0300d; ' "$n" 0; done
  echo "last: x"
} >"$CASE/log"
issue "many differences"
same "many differences: lines" "$(sed -n '/^```text$/,/^```$/p' "$CASE/body" | sed '1d;$d' | wc -l | tr -d ' ')" 200
same "many differences: the longest line" \
  "$(awk '{ if (length($0) > n) n = length($0) } END { print n }' "$CASE/body")" 200
grep -qx '52 more lines are left out. The log of the run has them.' "$CASE/body" ||
  fail "many differences: the text does not say that lines are left out"

new_case no-log
issue "no log"
same "no log: the text" "$(cat "$CASE/body")" \
  "The run failed before the start of the range, or its log was lost. The page of the run says which step failed.

$link"

# The workflow file. A later edit must not make it a gate, give the write token to the job that runs downloaded
# code, or hide a failure.
workflow="$(grep -vE '^ *#' "$root/.github/workflows/drift.yml")"
# block <key>: the lines of the top-level block <key>:. job <name>: the lines of that job.
block() { awk -v key="$1:" '$0 == key { on = 1; next } on && /^[^ ]/ { on = 0 } on && NF' <<<"$workflow"; }
job() { block jobs | awk -v key="  $1:" '$0 == key { on = 1; next } on && /^  [^ ]/ { on = 0 } on'; }
rights() { job "$1" | awk '$0 == "    permissions:" { on = 1; next } on && !/^      / { on = 0 } on'; }
line() { grep -qxF -- "$2" <<<"$1" || fail "workflow: no line '$2'"; }

same "workflow: triggers" "$(block on)" '  schedule:
    - cron: "17 12 * * 3"
  workflow_dispatch:'
same "workflow: jobs" "$(block jobs | grep -E '^  [^ ]' | tr -d ' \n')" "drift:issue:"
line "$workflow" 'permissions: {}'
same "workflow: rights of drift" "$(rights drift)" "      contents: read"
same "workflow: rights of issue" "$(rights issue)" $'      contents: read\n      issues: write'
same "workflow: blocks of rights" "$(grep -c '^ *permissions:' <<<"$workflow")" 3
same "workflow: runs of one branch" "$(block concurrency)" '  group: drift-${{ github.ref }}
  cancel-in-progress: false'
same "workflow: steps with a token" "$(grep -Ec 'GH_TOKEN|github\.token|secrets\.' <<<"$workflow")" 1
line "$(job issue)" '          GH_TOKEN: ${{ github.token }}'
line "$(job issue)" '    needs: drift'
line "$(job issue)" "    if: \${{ !cancelled() && needs.drift.result != 'success' && github.ref == 'refs/heads/main' }}"
same "workflow: commands of issue" "$(job issue | grep -E '^ *(- )?run:')" \
  '        run: bash scripts/drift.sh issue "$RUNNER_TEMP/drift-log"'
# A missing artifact does not stop the last step.
line "$(job issue | sed -n '/name: Open or update the issue$/,$p')" '        if: ${{ !cancelled() }}'
same "workflow: name of the artifact" "$(grep -c '^          name: drift-log$' <<<"$workflow")" 2
line "$(job drift)" '          path: ${{ runner.temp }}/drift/log'
line "$(job drift)" '          range/up.sh --drift 2>&1 | tee "$RUNNER_TEMP/drift/log"'
line "$(job drift)" '            --case default-expected 2>&1 | tee -a "$RUNNER_TEMP/drift/log"'
# With this shell, a step fails when the command before tee fails.
line "$(block defaults)" '    shell: bash'
! grep -q 'continue-on-error' <<<"$workflow" || fail "workflow: continue-on-error hides a failure"
same "workflow: actions without a pin" "$(grep -E '^ *(- )?uses:' <<<"$workflow" | grep -Ev '@[0-9a-f]{40} # v')" ""
same "workflow: checkouts without the token" "$(grep -c 'persist-credentials: false' <<<"$workflow")" \
  "$(grep -c 'uses: actions/checkout@' <<<"$workflow")"
for name in drift issue; do
  limits="$(job "$name" | sed -n 's/^        timeout-minutes: //p')"
  same "workflow: limits of the steps of $name" "$(grep -c . <<<"$limits")" "$(job "$name" | grep -c '^      - ')"
  sum="$(awk '{ sum += $1 } END { print sum }' <<<"$limits")"
  [ "$sum" -lt "$(job "$name" | sed -n 's/^    timeout-minutes: //p')" ] ||
    fail "workflow: the steps of $name take $sum minutes, more than the job has"
done
for pin in RUSTUP_VERSION RUSTUP_SHA256; do
  same "workflow: $pin" "$(sed -n "s/^      $pin: //p" <<<"$workflow")" \
    "$(sed -n "s/^      $pin: //p" "$root/.github/workflows/integration.yml")"
done

[ "$failures" -eq 0 ] || exit 1
echo "test_drift: PASS"
