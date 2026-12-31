#!/usr/bin/env bash
# Tests the temporary workflow .github/workflows/ci-experiments.yml and its scripts in scripts/experiments/: what the
# workflow may do, that a lost measurement never gives a pass, and that each limit can drop a result. It starts no
# machine, no nft and no cargo: machines.py and monitor.py need a runner. Delete it with the workflow.
#
# check.sh runs this test when one of these changes: scripts/experiments/ range/machines.toml .github/workflows/
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/test-ci-experiments.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# shellcheck source=scripts/lib/git-env.sh
. "$root/scripts/lib/git-env.sh"
clear_git_repo_env
failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
same() { [ "$2" = "$3" ] || fail "$1: got '$2', want '$3'"; }

# --- The workflow ----------------------------------------------------------------------------------------------------

file="$root/.github/workflows/ci-experiments.yml"
flow="$(grep -vE '^ *#' "$file")"
ci="$(grep -vE '^ *#' "$root/.github/workflows/ci.yml")"
block() { awk -v key="$1:" '$0 == key { on = 1; next } on && /^[^ ]/ { on = 0 } on && NF' <<<"$flow"; }
count() { grep -cE -- "$1" <<<"$flow" || true; }
same "triggers" "$(block on)" $'  push:\n    branches: [trial/ci-experiments]'
same "rights" "$(block permissions)" "  contents: read"
same "blocks of rights" "$(count 'permissions:')" 1
same "tokens and secrets" "$(count 'secrets|github\.token|GH_TOKEN|GITHUB_TOKEN')" 0
same "a cache action, an upload or a hidden failure" "$(count 'actions/cache|upload-artifact|continue-on-error')" 0
same "a read-only cache for each step with sccache" "$(count '^ +SCCACHE_GHA_RW_MODE: READ_ONLY$')" "$(count 'SCCACHE_GHA_ENABLED')"
same "steps with sccache" "$(count 'SCCACHE_GHA_ENABLED')" 1
same "checkouts without the token" "$(count 'persist-credentials: false')" "$(count 'uses: actions/checkout@')"
while IFS= read -r line; do
  grep -qxF -- "$line" <<<"$ci" || fail "ci.yml does not have the action or the pin '$line'"
done < <(grep -E '^ +(- )?(uses|version|RUSTUP_VERSION|RUSTUP_SHA256): ' <<<"$flow")
# sccache takes these variables into the key of each Rust crate, so another set of them misses the whole cache.
keys() { grep -E '^ +CARGO_[A-Z0-9_]+: ' | sed 's/^ *//' | sort -u; }
same "the variables CARGO_* of ci.yml" "$(keys <<<"$flow")" "$(keys <<<"$ci")"
# The experiments A and B have their results, so a push starts only the job build.
same "jobs that are off" "$(grep -B2 -x '    if: false' <<<"$flow" | head -n 1)" "  machines:"
same "the number of jobs that are off" "$(count '^    if: ')" 1
# Each step has a limit, and a job has more time than its steps, so that the table still comes.
awk '
  function done() { if (job != "" && (steps != limits || sum >= limit)) { print job ": " steps " steps, " limits " limits, " sum " of " limit " minutes"; bad = 1 } }
  /^jobs:/ { on = 1; next }
  !on { next }
  /^  [a-z]+:$/ { done(); job = $1; steps = limits = sum = limit = 0; jobs++ }
  /^    timeout-minutes:/ { limit = $2 }
  /^      - / { steps++ }
  /^        timeout-minutes:/ { limits++; sum += $2 }
  END { done(); if (jobs != 2) { print jobs " jobs"; bad = 1 } exit bad }
' <<<"$flow" >"$work/limits" || fail "time limits: $(cat "$work/limits")"
releases="$(sed -n 's/^        release: \[\(.*\)\]$/\1/p' <<<"$flow" | tr -d ' ' | tr ',' '\n' | sort)"
same "the releases" "$releases" "$(sed -n 's/^distribution = "\(.*\)"$/\1/p' "$root/range/machines.toml" | tr ' ' - | sort -u)"

# --- monitor.py, machines.py and table.py ----------------------------------------------------------------------------

python3 -I - "$root" "$work" <<'EOF' || fail "the scripts of the experiments"
import contextlib
import importlib.util
import io
import json
import pathlib
import sys

sys.dont_write_bytecode = True
root, work = map(pathlib.Path, sys.argv[1:])
bad = []


def script(name):
    spec = importlib.util.spec_from_file_location(name, root / "scripts/experiments" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def same(what, got, want):
    if got != want:
        bad.append(f"{what}: got {got!r}, want {want!r}")


# The lines of nft 1.0.6 of Debian 12 for one reload of each kind, on a machine that has the table.
monitor = script("monitor")
DELETE = "".join(f"delete rule inet seawall-p1 input handle {n}\n" for n in range(2, 7))
ADD = """add chain inet seawall-p1 input { type filter hook input priority filter - 10; policy drop; }
add rule inet seawall-p1 input iif "lo" accept
add rule inet seawall-p1 input handle 2 ct state established,related accept
add rule inet seawall-p1 input meta l4proto { 0-5, 7-255 } accept
add rule inet seawall-p1 input tcp dport { 0-8079, 8081-65535 } accept
add rule inet seawall-p1 input tcp dport 8080 ip saddr { 10.0.0.0/8 } accept
"""
TABLE = "add table inet seawall-p1\ndelete table inet seawall-p1\nadd table inet seawall-p1\n"
FLUSH = f"delete table inet operator\n{DELETE}delete chain inet seawall-p1 input\ndelete table inet seawall-p1\n"
OPERATOR = "add table inet operator\n"
SHOWN = {"one": [FLUSH + OPERATOR + TABLE + ADD, DELETE + ADD], "two": [FLUSH + OPERATOR, TABLE + ADD]}
LINES = {kind: [text.count("\n") for text in texts] for kind, texts in SHOWN.items()}


def judged(kinds, change=lambda texts: texts, skip=()):
    reader = monitor.Reader()
    texts = change([TABLE + ADD] + [text for kind in kinds for text in SHOWN[kind]])
    for number, text in enumerate(texts, 1):
        if number not in skip:
            for line in f"{text}# new generation {number} by process 7 (nft)".splitlines():
                reader.read(line)
    same("unknown lines", reader.unknown, [])
    result = monitor.judge(kinds, reader.done[1:], LINES)
    return result["false"], result["missed"], result["missing_numbers"], result["lines"] - result["lines_seen"]


same("a reload in one step", judged(["one"] * 3), (0, 0, 0, 0))
same("a reload in two steps", judged(["one", "two", "one"]), (0, 0, 0, 0))
same("the gap itself", [whole for _, whole, _ in (lambda r: [r.read(l) for t in SHOWN["two"] for l in (t + "# new generation 5").splitlines()] and r.done)(monitor.Reader())], [False, True])
quiet = lambda texts: [text.replace(FLUSH, "") if text == FLUSH + OPERATOR else text for text in texts]
same("a gap that the monitor does not show", judged(["two"], quiet)[1], 1)
late = lambda texts: [text.replace(ADD, "") if text == SHOWN["one"][0] else text for text in texts]
same("a gap in one step", judged(["one"], late)[0], 1)
short = lambda texts: [text.replace('add rule inet seawall-p1 input iif "lo" accept\n', "") for text in texts]
same("a table without a rule", judged(["one"], short)[0], 1)
same("a number that is missing", judged(["one", "one"], skip=(3,)), (None, None, 1, LINES["one"][1]))
reader = monitor.Reader()
for line in (monitor.LOST, "W: Received event for an unknown table.", "add table inet seawall-mark-1", "# new generation 9"):
    reader.read(line)
same("a loss, another line and a mark", (reader.lost, len(reader.unknown), reader.marks, reader.done[0][2]), (1, 1, {"seawall-mark-1"}, 0))

machines = script("machines")
text = (root / "range/machines.toml").read_text()
for release in ("debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04"):
    url, checksum = machines.pin(release, text)
    same(f"the pin of {release}", (url.startswith("https://"), release in url, len(checksum)), (True, True, 64))
same("the options of the kernel", machines.options("BOOT_IMAGE=/vmlinuz root=UUID=a ro console=ttyS0\n"), "root=UUID=a ro console=ttyS0")

# table.py. Each change of a whole set of records must give the verdict beside it.
table = script("table")
RELEASE = "debian-12"
PHASE = {"experiment": "monitor", "release": RELEASE, "false": 0, "missed": 0, "unclear": 0, "lost": 0, "unknown": 0}
PHASE |= {"missing_numbers": 0, "lines": 100, "lines_seen": 100, "example": ""}


def whole():
    records = [{"experiment": "boots", "release": RELEASE, "processors": 4, "accel": "kvm"}]
    for number in range(10):
        for at_once in (1, 3, 4):
            for machine in range(at_once):
                value = {"ssh": 8.0, "running": 9.0, "state": "running", "restart": 9.0}
                records.append({"experiment": "boot", "release": RELEASE, "at_once": at_once, "round": number, "machine": machine, **value})
    records += [{**PHASE, "phase": name, "one": 100, "two": 100} for name in ("idle", "busy")]
    records.append({**PHASE, "phase": "burst", "one": 1800, "two": 200})
    return records + [{**PHASE, "phase": "planted-loss", "lines_seen": 10, "lost": 1}]


def judge(kind, records, name, extra=""):
    path = work / "records.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records) + extra)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = table.main(kind, path, name)
    rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in out.getvalue().splitlines() if line.startswith("| ")]
    return code, {row[0]: row[-1] for row in rows[2:]}


def case(what, change, row, want, make=whole, kind="machines", name=RELEASE):
    records = make()
    records = change(records) or records
    code, rows = judge(kind, records, name)
    same(f"{what}: {row}", rows.get(row), want)
    same(f"{what}: the exit code", code, 1 if want == "not measured" else 0)
    others = {key: value for key, value in rows.items() if key != row and value not in ("pass", "-")}
    return others


def put(index, **values):
    return lambda records: records[index].update(values)


code, rows = judge("machines", whole(), RELEASE, '{"experiment": "boot", "rel')
same("a whole run", (code, set(rows.values()), len(rows)), (0, {"pass", "-"}, 21))
same("no records", judge("machines", [], RELEASE)[0], 1)
same("no records: a pass", "pass" in judge("machines", [], RELEASE)[1].values(), False)
same("records of another release", judge("machines", whole(), "debian-13")[0], 1)
SSH, STARTS, RESTARTS = "A: start to SSH, 3 at once", "A: starts that hang", "A: restarts that hang"
# Record 2 is the first machine of the first round with three.
same("others", case("a slow machine", put(2, ssh=15.1), SSH, "dropped"), {})
case("a lost start", lambda records: records.pop(2) and None, SSH, "not measured")
case("a lost start", lambda records: records.pop(2) and None, STARTS, "not measured")
case("a lost start", lambda records: records.pop(2) and None, RESTARTS, "not measured")
case("a restart that hangs", put(2, error="restart: restart: no answer"), RESTARTS, "dropped")
case("two processors", put(0, processors=2), SSH, "not measured")
case("no KVM", put(0, accel="tcg"), RESTARTS, "not measured")


def no_start(records):
    records[2] = {key: records[2][key] for key in ("experiment", "release", "at_once", "round", "machine")}
    records[2]["error"] = "start: start: no answer"


code, rows = judge("machines", (lambda r: no_start(r) or r)(whole()), RELEASE)
same("a start that hangs", (rows[SSH], rows[STARTS], rows[RESTARTS]), ("dropped", "dropped", "not measured"))
IDLE, BUSY, BURST, LOSS = -4, -3, -2, -1
case("a false gap", put(IDLE, false=1), "B: reloads in one step, idle", "dropped")
case("a missed gap", put(BUSY, missed=1), "B: reloads in two steps, busy", "dropped")
case("too few reloads", put(IDLE, two=49), "B: reloads in two steps, idle", "not measured")
case("too few reloads", put(IDLE, two=49), "B: lines of the monitor, idle", "not measured")
case("reloads that were not compared", put(IDLE, unclear=1, lost=1, lines_seen=99), "B: reloads in one step, idle", "not measured")
case("a silent loss", put(BURST, lines_seen=99), "B: lines of the monitor, burst", "dropped")
case("a loss that shows", put(BURST, lines_seen=99, lost=1, unclear=2000), "B: lines of the monitor, burst", "pass")
case("a loss that shows", put(BURST, lines_seen=99, lost=1, unclear=2000), "B: reloads in one step, burst", "-")
case("a phase that did not run", lambda records: records.pop(BURST) and None, "B: lines of the monitor, burst", "not measured")
case("a planted loss that is silent", put(LOSS, lost=0), "B: control, a monitor that is stopped", "dropped")
case("no planted loss", put(LOSS, lines_seen=100), "B: control, a monitor that is stopped", "not measured")


def builds():
    base = {"experiment": "build", "commit": "c", "processors": 4, "first": 40.0, "hits": 400, "misses": 0, "cache_errors": 0}
    records = []
    for tree, seconds in (("present", 110.0), ("one-program", 80.0)):
        records.append({**base, "tree": tree, "change": False, "seconds": seconds, "programs": 9, "tests": 50})
        records += [{**base, "tree": tree, "change": True, "seconds": seconds, "programs": 9, "hits": 350, "misses": 50}] * 2
    return [dict(r) for r in records]


ONE, GAIN, TESTS = "C: one program for each crate", "C: gain", "C: no test is lost"
of_builds = {"make": builds, "kind": "build", "name": "trial/x"}
same("a whole run of C", case("C", lambda records: None, GAIN, "pass", **of_builds), {})
case("C, a slow build", put(5, seconds=90.1), ONE, "dropped", **of_builds)
case("C, a small gain", lambda records: [r | {"seconds": 104.0} if r["tree"] == "present" else r for r in records], GAIN, "dropped", **of_builds)
case("C, fewer tests", put(3, tests=49), TESTS, "dropped", **of_builds)
case("C, a build that is missing", lambda records: records.pop() and None, ONE, "not measured", **of_builds)
case("C, a cold cache", put(3, hits=300, misses=100), ONE, "not measured", **of_builds)
case("C, a cold cache of the present tree", put(0, hits=300, misses=100), GAIN, "not measured", **of_builds)
case("C, a cache that kept the change", put(5, misses=0), ONE, "not measured", **of_builds)
case("C, no cache", lambda records: [{k: v for k, v in r.items() if k not in ("hits", "misses")} for r in records], GAIN, "not measured", **of_builds)
code, rows = judge("build", builds()[:3], "")
same("C without a branch", (code, set(rows.values()), GAIN in rows), (0, {"pass", "-"}, False))
code, rows = judge("build", builds()[:3], "trial/x")
same("C with a branch that was not built", (code, rows[GAIN]), (1, "not measured"))

for line in bad:
    print(f"FAIL: {line}", file=sys.stderr)
sys.exit(1 if bad else 0)
EOF

# --- build.py, with stand-ins for cargo and sccache --------------------------------------------------------------------

mkdir -p "$work/bin" "$work/clone/crates/protocol/src"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
# Notes each call with the commit, the change and what an earlier build left.
set -eu
marker=no
! grep -q experiment_marker crates/protocol/src/lib.rs || marker=yes
left=no
[ ! -e target/tests ] || left=yes
echo "$1 $(cat tree) change=$marker left=$left" >>"$CALLS"
[ "$1" != test ] || {
  mkdir -p target
  touch target/tests
  [ ! -e "$CALLS.fail" ] || exit 101
  printf '#!/bin/sh\nprintf "a: test\\nb::c: test\\nd: benchmark\\n"\n' >target/program
  chmod +x target/program
  echo '{"reason":"compiler-artifact","profile":{"test":false},"executable":"/bin/false"}'
  echo '{"reason":"compiler-artifact","profile":{"test":true},"executable":null}'
  echo '{"reason":"compiler-artifact","profile":{"test":true},"executable":"'"$PWD"'/target/program"}'
}
EOF
cat >"$work/bin/sccache" <<'EOF'
#!/bin/sh
[ "$1" = --zero-stats ] ||
  echo '{"stats":{"cache_hits":{"counts":{"Rust":7,"C/C++":5}},"cache_misses":{"counts":{"Rust":2}},"cache_errors":{"counts":{}}}}'
EOF
chmod +x "$work/bin/cargo" "$work/bin/sccache"
export CALLS="$work/calls"
cd "$work/clone"
git init -q -b main .
git config user.name t
git config user.email t@example.invalid
echo target >.gitignore
echo present >tree
echo '// protocol' >crates/protocol/src/lib.rs
git add . && git -c commit.gpgsign=false commit -qm present
git checkout -qb other && echo one >tree && git -c commit.gpgsign=false commit -qam one
git update-ref refs/remotes/origin/trial/one HEAD
git checkout -q main
build() { PATH="$work/bin:$PATH" RUSTC_WRAPPER=sccache python3 -I "$root/scripts/experiments/build.py" "$@"; }
build "$work/out" trial/one >/dev/null 2>"$work/err" || fail "build.py: $(cat "$work/err")"
same "build.py: the builds" "$(grep '^test' "$CALLS" | tr '\n' ';')" \
  "test present change=no left=no;test one change=no left=no;test present change=yes left=no;test one change=yes left=no;test present change=yes left=no;test one change=yes left=no;"
same "build.py: the records" "$(python3 -I -c '
import json, sys
for r in map(json.loads, open(sys.argv[1])):
    print(r["tree"], r["change"], r["programs"], r.get("tests"), r["hits"], r["misses"], r["cache_errors"])' "$work/out/records.jsonl" | sort | uniq -c | sed 's/^ *//' | tr '\n' ';')" \
  "1 one-program False 1 2 7 2 0;2 one-program True 1 None 7 2 0;1 present False 1 2 7 2 0;2 present True 1 None 7 2 0;"
same "build.py: the clone afterwards" "$(git rev-parse HEAD) $(git status --porcelain) $(ls -d target 2>/dev/null)" "$(git rev-parse main)  "
if build "$work/none" trial/nothing >/dev/null 2>&1; then fail "build.py: a branch that does not exist counts"; fi
touch "$CALLS.fail"
if build "$work/failed" >/dev/null 2>&1; then fail "build.py: a build that fails counts"; fi
[ ! -e "$work/failed/records.jsonl" ] || fail "build.py: a build that failed left a record"
rm "$CALLS.fail"
echo x >>tree
if build "$work/dirty" >/dev/null 2>&1; then fail "build.py: a clone with changes counts"; fi

[ "$failures" -eq 0 ] || exit 1
echo "test_ci_experiments: PASS"
