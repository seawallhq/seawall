# Code review: TEST-2323

Note: the code-review skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #14 at head `70dec9b5ce214a4c456d0355b78e4bf1f2ada94d`. The instructions call for finder angles that a single agent runs in sequence; this one agent ran all of them itself, with no subagents. The instructions the skill gave its fork carried the header of its high level; this run followed them as written. The output holds no local absolute paths, so nothing in it was replaced.

## Output

```json
[
  {
    "file": "crates/cli/src/main.rs",
    "line": 298,
    "summary": "`seawall evidence anchor <file>` deletes any existing `<file>.tmp` before it writes, even one the operator made and that no anchor run left behind. It happens in `write_anchor`, which calls `fs::remove_file` on `<file>.tmp` unconditionally. Fix: only remove the temporary file when it is a leftover of this command (for example a name with a fixed `.seawall-anchor.tmp` suffix), or refuse when it exists.",
    "failure_scenario": "The operator keeps `notes.tmp` beside `notes` and runs `seawall evidence anchor notes` → `notes.tmp` is removed without a word, then replaced by the anchor rename.",
    "severity": "nit"
  },
  {
    "file": "crates/cli/src/main.rs",
    "line": 601,
    "summary": "An `init` that stops part way, for example on a power loss or a kill after the read key folder exists, cannot be run again: the next run refuses with `already_initialised` because `<keys>/gw` exists, although `<etc>/installation`, which marks a finished init, is missing. The rollback in `init` covers only errors the process sees. Fix: document the manual cleanup, or let the pre-check name the partial state (key folders present, no installation file) in its detail.",
    "failure_scenario": "`seawall init` is killed after `<keys>/gw/read` is written → every later `seawall init` exits 1 with `already_initialised: <keys>/gw exists already`, and no message says the earlier run never finished.",
    "severity": "nit"
  },
  {
    "file": "crates/cli/src/main.rs",
    "line": 214,
    "summary": "A usage error, `--help` or `--version` prints clap's text and no `fingerprint:` line and no JSON object, even with `--json`, while the module doc says every command ends by printing the latest fingerprint and prints one JSON object with `--json`. It comes from `Cli::parse()` in `main`, which exits inside clap. Fix: state in the module doc and section 7 of the design that a usage error prints clap's text only, or map the clap error to the JSON form.",
    "failure_scenario": "A script runs `seawall --json evidence export` (no dir) and parses standard output as JSON → it gets an empty standard output and clap's text on standard error, exit 2.",
    "severity": "nit"
  }
]
```

## Triage

1. `crates/cli/src/main.rs:298` (nit): follow-up. Removing the leftover `<file>.tmp` is the designed behaviour of `evidence anchor` (section 7 of the design names `<file>.tmp`), and `create_new` already guards the write. A change of the temporary name or a refusal changes the documented behaviour, so it is not a trivial fix. Recorded in followups.md.
2. `crates/cli/src/main.rs:601` (nit): follow-up. The refusal on `<keys>/gw` is the designed rule of section 7 ("so it never replaces a key"). A rollback after a kill cannot run in the process, so the fix is documentation or a clearer detail. Recorded in followups.md.
3. `crates/cli/src/main.rs:214` (nit): follow-up. Clap handles usage errors before any command runs, and the design gives exit code 2 for them. Saying so in the module doc and the design is a documentation change for a later task. Recorded in followups.md.

No finding is important, none is marked to fix and none is contested.

Blocking issues: none
