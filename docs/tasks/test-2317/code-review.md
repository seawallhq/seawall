# Code review: TEST-2317

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #5 at head `48992d1be01785887c2f83ec049dc3e56b52c679`. The instructions call for finder angles that one agent runs in sequence; this one agent ran them all itself. The output held no local absolute path. The triage names a temporary folder as `<scratchpad>/...`, a placeholder in backticks, because `scripts/check_docs.py` refuses local absolute paths.

## Output

```json
[
  {
    "file": "scripts/verify_chain.py",
    "line": 117,
    "summary": "On a record line with deeply nested JSON, the verifier dies with a Python traceback instead of printing a `verify_chain: FAIL <file>:<line>:` line. `_has_surrogate` recurses once per nesting level and `json.loads` at line 147 can raise `RecursionError` too, but `verify` catches only `ValueError` at line 202. Lines nested between 129 and about 1000 levels get `verify_chain: OK`, although serde_json, and so the crate's `verify_chain`, rejects nesting deeper than 128. Fix: in `check_line`, reject nesting deeper than 128 with a `ValueError`, catch `RecursionError` next to `ValueError` at line 202, and add a case to `scripts/tests/test_verify_chain.sh`.",
    "failure_scenario": "A correctly chained line whose `inputs` is 3000 nested arrays: the verifier prints `RecursionError: maximum recursion depth exceeded` and no FAIL line. A line nested 200 deep gets `verify_chain: OK` from Python, while the crate's `verify_chain` fails the same record.",
    "severity": "important"
  },
  {
    "file": "scripts/verify_chain.py",
    "line": 148,
    "summary": "The verifier accepts integer literals that serde_json rejects as out of range, against the documented rule that numbers are finite. The `parse_float` hook only sees literals with a fraction or an exponent, so an integer literal of any size becomes a Python int, while serde_json turns it into an f64 and rejects an infinite one. Fix: add a `parse_int` hook that rejects an integer whose `float()` is not finite.",
    "failure_scenario": "A correctly chained line whose `inputs` is `1` followed by 400 zeros: `verify_chain.py` prints `verify_chain: OK`, and the crate's `verify_chain` fails it with a number-out-of-range error.",
    "severity": "nit"
  },
  {
    "file": "docs/evidence-schema.md",
    "line": 73,
    "summary": "The exit-code table says every exit 2 prints `verify_chain: ERROR <what>` on standard error, and lists a usage error among them. For a usage error, argparse prints `usage: verify_chain ...` and `verify_chain: error: ...` instead. Fix: say that a usage error prints the argparse usage message and exits 2.",
    "failure_scenario": "`python3 scripts/verify_chain.py --bogus` exits 2 with `verify_chain: error: unrecognized arguments`, so a script that matches the documented `verify_chain: ERROR` prefix misreads it.",
    "severity": "nit"
  },
  {
    "file": "docs/evidence-schema.md",
    "line": 33,
    "summary": "'The integers are unsigned 64-bit values' reads as a rule for every integer in a line, but integers inside `inputs` and `outputs` can be negative and both verifiers accept them. Fix: write '`v` and `seq` are unsigned 64-bit integers.'",
    "failure_scenario": "A reviewer who has only the record and this page sees `\"exit\":-1` in `outputs` and judges a valid record malformed.",
    "severity": "nit"
  },
  {
    "file": "crates/evidence/tests/chain_tests.rs",
    "line": 392,
    "summary": "Blessing the sample can fail at random when run without the test filter. Under `EVIDENCE_BLESS=1`, `sample_written_by_the_crate` deletes and rewrites `tests/sample/record` while `sample_verified_by_the_crate` reads it on another test thread. Fix: return early from `sample_verified_by_the_crate` when `EVIDENCE_BLESS=1`.",
    "failure_scenario": "`EVIDENCE_BLESS=1 cargo test -p evidence`: `sample_verified_by_the_crate` reads the directory between `remove_dir_all` and the copies and fails with NotFound or a wrong fingerprint.",
    "severity": "nit"
  },
  {
    "file": "scripts/verify_chain.py",
    "line": 97,
    "summary": "The `_pairs` docstring says it refuses a key with a surrogate code point, but it only refuses duplicate keys; surrogates are checked in `_has_surrogate`. Fix: change the docstring to 'refuses a duplicate key'.",
    "failure_scenario": "A maintainer trusts the docstring, drops the `_has_surrogate` call as redundant, and keys holding `\\ud800` are no longer rejected.",
    "severity": "nit"
  },
  {
    "file": "docs/tasks/test-2317/followups.md",
    "line": 5,
    "summary": "The P2 follow-up says to catch `RecursionError` 'next to `ValueError` in `process`', but `scripts/verify_chain.py` has no `process` function; the handler is in `verify`. Fix: name `verify`.",
    "failure_scenario": "Whoever picks up the follow-up searches for `process`, finds nothing, and may put the handler in the wrong place.",
    "severity": "nit"
  },
  {
    "file": "crates/evidence/tests/sample/record/evidence-000001.jsonl",
    "line": 1,
    "summary": "The sample is compared byte for byte and hashed, but the repository has no `.gitattributes` to stop git from rewriting its line endings. On a checkout with `core.autocrlf=true`, both the Rust comparison and the Python test fail. Fix: add a `.gitattributes` entry such as `crates/evidence/tests/sample/** -text`.",
    "failure_scenario": "A clone with `core.autocrlf=true` gets CRLF sample files: `sample_written_by_the_crate` reports that `evidence-000001.jsonl` differs, and `test_verify_chain.sh` fails on the whole-sample case.",
    "severity": "nit"
  }
]
```

## Triage

1.  **Fix** (important, blocking): `scripts/verify_chain.py` deep nesting. Reproduced with Python 3.15.3: a one-line record in `<scratchpad>/deep` whose `inputs` nests 3000 arrays ends with `RecursionError: maximum recursion depth exceeded` and no FAIL line, and a line nested 200 deep prints `verify_chain: OK`. serde_json 1.0 has a default recursion limit of 128, and the crate's `parse_line` uses `serde_json::from_str`, so the two verifiers disagree. The fix also replaces the `[P2]` follow-up of diff review round 1, which the fix removes from `followups.md`.
2.  **Fix** (nit, trivial): integer range. Reproduced: a line whose `inputs` is `1` and 400 zeros prints `verify_chain: OK`. The crate's `serde_json` has no `arbitrary_precision` feature (`crates/evidence/Cargo.toml` enables only `float_roundtrip`), so it reads the literal as an infinite f64 and fails. A `parse_int` hook is a few lines.
3.  **Fix** (nit, trivial): the usage-error row of the exit-code table. argparse prints its own usage message. One sentence; it also closes the matching `[P3]` in `followups.md`.
4.  **Fix** (nit, trivial): "The integers are unsigned 64-bit values" in `docs/evidence-schema.md` line 33. `_uint` applies only to `v` and `seq`. One sentence; it also closes the matching `[P3]` in `followups.md`.
5.  **Fix** (nit, trivial): the bless race. `cargo test` runs tests on parallel threads, and `sample_verified_by_the_crate` reads `tests/sample/record`, which the bless branch at line 392 deletes and rewrites. The documented command filters to one test, so only an unfiltered run hits it. An early return under `EVIDENCE_BLESS=1` is two lines.
6.  **Fix** (nit, trivial): the `_pairs` docstring at line 97 names a surrogate check that the function does not make. One word change.
7.  **Fix** (nit, trivial): `followups.md` line 5 names `process`; `grep -n "^def " scripts/verify_chain.py` lists no such function, and the `except ValueError` is at line 202 in `verify`. The fix of finding 1 removes that entry anyway.
8.  **Follow-up** (nit): `.gitattributes` for the sample. The repository has no `.gitattributes`, but the targets are Debian and Ubuntu and no contributor setup uses `core.autocrlf`. A repository-wide line-ending policy is a choice for its own task, so the finding goes to `followups.md`.

Blocking issues: none
