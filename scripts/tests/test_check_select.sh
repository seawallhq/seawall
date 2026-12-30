#!/usr/bin/env bash
# Tests what scripts/check.sh runs for a change: the wrong steps or test programs run, or a doubt leaves something out.
# The real check.sh, the real plan of xtask and the real crates of this repository run in a temporary repository.
# A stand-in cargo starts no build and no test and keeps the list of the selected programs. The rules themselves have
# their tests in crates/xtask/src/check_plan.rs.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
# Inside the pre-push hook, the GIT_* variables point at the real repository.
while IFS= read -r var; do
  unset "$var"
done < <(env | sed -n 's/^\(GIT_[A-Za-z0-9_]*\)=.*/\1/p')
# The run that starts this test can have these set.
unset SEAWALL_CHECK_ALL SEAWALL_CHECK_SELECT SEAWALL_CHECK_COMPILE_ONLY SEAWALL_CHECK_FRESH CI SEAWALL_ZIG
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

work="$(mktemp -d "${TMPDIR:-/tmp}/check-select.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
XTASK="$(cd "$root" && cargo build --locked -q -p xtask --message-format=json-render-diagnostics |
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')" || exit 1
(cd "$root" && cargo metadata --format-version 1 --locked --no-deps) >"$work/metadata" || exit 1
ONLY="$work/only"
METADATA="$work/metadata"
export XTASK ONLY METADATA

bin="$work/bin"
mkdir "$bin"
for tool in gitleaks shellcheck cargo-deny npm; do
  printf '#!/usr/bin/env bash\necho 1.0\n' >"$bin/$tool"
done
# The tool check also asks node for the path of Chrome.
# shellcheck disable=SC2016 # $1 is the one of the stand-in.
printf '#!/usr/bin/env bash\n[ "$1" != --version ] || echo 1.0\n' >"$bin/node"
printf '#!/usr/bin/env bash\necho "everystate 0.4.14"\n' >"$bin/everystate"
printf '#!/usr/bin/env bash\necho "host: stand-in"\n' >"$bin/rustc"
cat >"$bin/cargo" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = --config ]; then
  # ['<xtask>','test-run','<ledger>','<mode>','--only','<list>']
  IFS="'" read -r -a runner <<<"$2"
  echo recorded >>"${runner[5]}"
  [ "${runner[9]:-}" != --only ] || cp "${runner[11]}" "$ONLY"
fi
case " $* " in
  *" metadata "*)
    # Only the first call, which is the one for the plan.
    if [ "${BROKEN:-}" = metadata ] && [ ! -e "$METADATA.broke" ]; then
      : >"$METADATA.broke"
      exit 1
    fi
    cat "$METADATA"
    ;;
  *" check-plan "*)
    while [ "$1" != check-plan ]; do shift; done
    case "${BROKEN:-}" in
      plan) exit 1 ;;
      last-line) "$XTASK" "$@" | sed '$d' ;;
      *) "$XTASK" "$@" ;;
    esac
    ;;
  *" build "*) printf '{"executable":"%s"}\n' "$0" ;;
esac
EOF
chmod +x "$bin"/*

repo="$work/repo"
git init -q -b main "$repo" && cd "$repo" || exit 1
mkdir -p scripts/tests scripts/lib specs web
cp "$root/scripts/check.sh" scripts/check.sh
cp "$root/scripts/lib/crates.sh" scripts/lib/crates.sh
printf 'raise SystemExit(0)\n' >scripts/check_docs.py
printf '[workspace]\n' >Cargo.toml
echo '{}' | tee specs/suite.json >web/package.json
: >deny.toml
git add -A && git commit -qm base && git update-ref refs/remotes/origin/main HEAD || exit 1
base="$(git rev-parse HEAD)"

failures=0
report() {
  echo "FAIL check select ($name): $1"
  printf '%s\n' "$out" | sed 's/^/  | /'
  failures=$((failures + 1))
}

always="tools helper-sums-untracked gitleaks docs fmt"
rust="helper-build clippy test"
everything="$rust deny shellcheck specs shell-tests test-faults cli-check test-ranges feature-leak web"
# case_of <file> <steps> <programs that must run> [<env assignment>...]: runs check.sh with this one changed file, or
# with none, and compares the steps after the ones that always run.
case_of() {
  local file=$1 want=$2 programs=$3 steps program got
  shift 3
  name="${file:-no file}${1:+, $*}"
  if [ -n "$file" ]; then
    mkdir -p "$(dirname "$file")" && echo changed >>"$file"
  fi
  rm -f "$ONLY"
  out="$(env PATH="$bin:$PATH" "$@" bash scripts/check.sh 2>&1)"
  steps="$(sed -n 's/^==> //p' <<<"$out" | grep -vx plan | paste -sd ' ' -)"
  if [ "$steps" != "$always $want" ] || [[ "$(tail -n 1 <<<"$out")" != "check.sh: PASS "* ]]; then
    report "the steps are: $steps, want: $always $want"
  fi
  for program in $programs; do
    grep -qx "$program" "$ONLY" || report "the tests of $program do not run"
  done
  if [ "$want" = "$everything" ] && { [ -e "$ONLY" ] || ! grep -q "^check.sh: runs everything: " <<<"$out"; }; then
    report "the run leaves out a program, or does not say why it runs everything"
  fi
  # ci.yml takes this line for a run of everything, and the merge queue then takes the pass (AGENTS.md, "What a run
  # leaves out").
  got=no
  [ "$(tail -n 2 <<<"$out" | head -n 1)" != "check.sh: every step ran" ] || got=yes
  [ "$got" = "$([ "$want" = "$everything" ] && echo yes || echo no)" ] || report "it says that every step ran: $got"
  git reset -q --hard "$base" && git clean -qfd || exit 1
}

gate="$rust shell-tests test-faults cli-check test-ranges"
# The lowest shared crate, a check file and one file of a crate, whose source the tests of xtask read.
case_of crates/protocol/src/names.rs "$gate" "protocol checks gateway cli range-test xtask"
case_of checks-library/ssh.toml "$gate" "checks gateway cli web"
case_of crates/gateway/src/health.rs "$gate" "gateway cli protocol/names_tests xtask/xtask"
case_of web/src/app.tsx "shell-tests web" ""
case_of range/domain/zones/range.test.zone "$rust shell-tests test-ranges" range-stubs/range_files_tests
# A crate with no range test, the text of a crate, which no build reads, and a text that a test does read.
case_of crates/record-trace/src/main.rs "$rust shell-tests" record-trace
case_of crates/gateway/README.md shell-tests ""
case_of checks-library/README.md "$gate" checks
case_of new-folder/file "$everything" ""
case_of "" "$everything" ""
for broken in metadata plan last-line; do
  case_of web/src/app.tsx "$everything" "" BROKEN="$broken"
done
git update-ref -d refs/remotes/origin/main
case_of web/src/app.tsx "$everything" ""

# Each file outside web/ that a script of web/ names from its own folder. Without a rule, a change of it leaves the
# step web out.
cd "$root" || exit 1
# shellcheck disable=SC2016 # The pattern has a $ of its own.
outside="$(git ls-files -- 'web/*.mjs' 'web/*.ts' 'web/*.tsx' 'web/*.css' 'web/*.html' 'web/*.json' | python3 -c '
import os, re, sys
for file in sys.stdin.read().split():
    for path in re.findall(r"""["\x27`(](\.\./[^"\x27`)$]*)""", open(file, encoding="utf-8").read()):
        path = os.path.normpath(os.path.join(os.path.dirname(file), path))
        if not path.startswith("web/") and os.path.exists(path):
            print(path)' | sort -u)"
name="the files that web/ reads"
out="$outside"
[ -n "$outside" ] || report "no script names a file outside web/, so the search is broken"
printf 'one\tcrates/one\t\t\n' >"$work/crates"
while IFS= read -r file; do
  echo "$file" >"$work/files"
  out="$("$XTASK" check-plan "$work/crates" "$work/files")"
  grep -q '^run web: ' <<<"$out" ||
    report "a change of $file does not run the step web"
done <<<"$outside"

[ "$failures" -eq 0 ] || exit 1
echo "test_check_select: ok"
