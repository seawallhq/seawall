# Evidence record format

This page describes the record of Seawall for a reviewer who has only the record and this repository. The reasons for the format are in the design section [Record](designs/seawall.md#record). The writer is the `evidence` crate in [crates/evidence/](../crates/evidence/), and the verifier that needs only Python is [scripts/verify_chain.py](../scripts/verify_chain.py).

## Files

The record is one directory. Its files are named `evidence-NNNNNN.jsonl`, with six digits, numbered from `evidence-000001.jsonl` with no gap. The readers ignore every other name in the directory, and a number with another spelling, such as `evidence-1.jsonl`, does not count.

*   The writer rotates by size. When the next line takes the highest-numbered file past the size limit, the writer starts the next file. A line longer than the limit still goes into an empty file.
*   Only the last file can be empty. An empty file before the last one is malformed.
*   A directory with no record file is an empty chain. Its last fingerprint is 64 zeros.

## Lines

Each line is one JSON object in UTF-8 and ends with one line feed. The object has exactly these 13 keys, in this order, with no whitespace between tokens:

| Key | Type |
| --- | --- |
| `v` | integer, always `1` |
| `installation` | string |
| `seq` | integer from 1, the previous line's `seq` plus 1 |
| `time` | string, as the caller writes it |
| `corr` | string or `null` |
| `kind` | string, one of the kinds below |
| `component` | string or `null` |
| `target` | string or `null` |
| `action` | string or `null` |
| `inputs` | any JSON value |
| `outputs` | any JSON value |
| `state` | string or `null`, as the kind allows |
| `prev` | 64 lower-case hexadecimal characters |

`v` and `seq` are unsigned 64-bit integers. No object in a line, nested ones included, has a duplicate key. Arrays and objects nest at most 127 deep, the line's own object included, because `serde_json` refuses deeper nesting. Numbers are finite, also an integer too large for 64 bits, and strings hold no lone surrogate code point.

The crate writes every value with `serde_json`. It sorts the object keys inside `inputs` and `outputs` and escapes strings as JSON requires.

## Kinds and states

| Kind | States |
| --- | --- |
| `check` | `finding`, `clean`, `not_checked` or `check_failed` |
| `outcome` | `applied`, `reversed`, `failed` or `unknown` |
| `intent`, `refusal`, `approval`, `placed`, `removed`, `control` | `null` |

What each kind records is in the design section [Record](designs/seawall.md#record).

### Control lines

The gateway writes one `control` line for each `stop` and each `resume` request:

*   `action` is `stop` or `resume`.
*   `inputs` holds the caller and the request, `{"op":"stop"}` or `{"op":"resume"}`, as on every line of a request.
*   `target` and `corr` are `null`.
*   `outputs` is `{"stopped":<true or false>,"was_stopped":<true or false>}`: the stop state after the request and before it.

The last `control` line of the record decides whether the gateway starts stopped.

### Recovered outcome lines

At start, the gateway writes an `outcome` line for each fix action that the record leaves open. It first reads the helper's fact `pending` on the target. Such a line has:

*   `action` `apply` or `reverse`, the action that it settles.
*   `corr` the plan id, and `target` the plan's target.
*   `inputs` `{"op":"recover"}`, because no caller asked for it.
*   `outputs` `{"plan_id":"<id>","recovered":true,"pending":[<plan ids>] or null,"reason":<reason or null>}`. When the read of `pending` failed, `pending` is null and `reason` holds the reason.
*   `state` `unknown` when `pending` lists the plan id or its read failed, else `failed` for an apply and `reversed` for a reverse.

[docs/agents.md](agents.md), "Recovery at start", gives the rules.

## Fingerprints and the chain

The fingerprint of a line is the SHA-256 of the line's bytes without its line feed, in lower-case hexadecimal. The `prev` of each line is the fingerprint of the line before it. The first line of the record has 64 zeros. The chain goes on across files: the first line of a file holds the fingerprint of the last line of the file before it.

The last fingerprint of the record is the fingerprint of its last line.

## Anchor file

An anchor file holds the last fingerprint that the operator stored off the machine: 64 lower-case hexadecimal characters and a line feed. The verifier ignores whitespace around the fingerprint. The command `seawall evidence anchor <file>` writes this format. [crates/evidence/tests/sample/last-fingerprint](../crates/evidence/tests/sample/last-fingerprint) is an example.

## Running the verifier

The verifier needs Python 3.9 or newer and nothing outside the standard library:

```sh
python3 scripts/verify_chain.py [--anchor <file>] <record directory>
```

It checks every line in order and stops at the first failure. For each line it checks the line feed, UTF-8, the nesting depth, the keys and their order, the types, `v`, the kind and its state, `seq` and `prev`.

| Exit | Last line of the output | Meaning |
| --- | --- | --- |
| 0 | `verify_chain: OK <fingerprint>` | The chain is whole. The fingerprint is the last one. |
| 0 | `verify_chain: OK <fingerprint> anchor matches` | The chain is whole, and its last fingerprint equals the anchor. |
| 1 | `verify_chain: FAIL <file>:<line>: <reason>` | A line is malformed, or the chain breaks at this line. Line 0 names a problem of the file itself, such as a missing file or an empty file before the last. |
| 1 | `verify_chain: ANCHOR MISMATCH last <fingerprint> anchor <fingerprint>` | The chain is whole, but its last fingerprint differs from the anchor. |
| 2 | `verify_chain: ERROR <what>` on standard error | A missing directory, an unreadable file or an anchor file that does not hold a fingerprint. |
| 2 | `verify_chain: error: <what>` on standard error, after the usage line | A usage error, such as an unknown option or a missing record directory. |

An edited line breaks the chain at the next line, whose `prev` no longer matches. A removed line or two swapped lines break it at the first line out of place, through `seq` or `prev`.

## What the verifier does not check

The crate's `verify_chain` also rebuilds each line from its fields and compares the bytes. In this way it checks the whitespace between tokens, the order of the keys inside `inputs` and `outputs` and the escaping of strings. The Python verifier leaves that canonical check out, because Python and `serde_json` print some numbers differently, such as `1e+20` against `1e20`. The fingerprints cover the raw bytes, so an edit of a line still breaks the chain.

## What the chain cannot show

No later line holds the fingerprint of the last line. Without an anchor, the chain cannot show these changes:

*   The last line edited.
*   The last line removed, or the last few lines removed.
*   The last file removed.
*   The whole record removed or replaced by a directory with no record file.

Only an anchor that the operator stored off the machine shows them, as `ANCHOR MISMATCH`.

## The fixed sample

[crates/evidence/tests/sample/](../crates/evidence/tests/sample/) holds a record of seven lines in two files, one line of each kind but `control`, and its last fingerprint. The Rust test `sample_written_by_the_crate` in [crates/evidence/tests/chain_tests.rs](../crates/evidence/tests/chain_tests.rs) writes the same events with the crate and compares the files byte for byte. The test `sample_verified_by_the_crate` checks the sample with the crate's `verify_chain`. [scripts/tests/test_verify_chain.sh](../scripts/tests/test_verify_chain.sh) runs the Python verifier on the sample and on edited copies of it.

After an intended change of the line format, rebuild the sample and commit it:

```sh
EVIDENCE_BLESS=1 cargo test -p evidence --locked --test chain_tests sample_written_by_the_crate
```
