#!/usr/bin/env bash
# The runner stub test: the parse check of .claude/workflows/task-runner.js, the
# grep for clocks and randomness, then the stub flows of stub.mjs.
# It needs node. It runs from the root of the clone, wherever it is started.
set -euo pipefail
cd "$(dirname "$0")/../../.."

runner=".claude/workflows/task-runner.js"
here="scripts/tests/task-runner"

node -e '
const fs = require("fs")
const src = fs.readFileSync(process.argv[1], "utf8").replace("export const meta =", "const meta =")
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor
new AsyncFunction("args", "agent", "phase", "log", src)
' "$runner"
echo "ok   parse check"

if grep -nE 'Date\.now|Math\.random|new Date\(\)' "$runner"; then
  echo "FAIL $runner uses a clock or randomness: a workflow script must be deterministic" >&2
  exit 1
fi
echo "ok   no Date.now, Math.random or new Date()"

node "$here/stub.mjs"
